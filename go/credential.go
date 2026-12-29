package keelie

// Talk to keelie with your SDK credential.
//
// The usage reporter and the AI Catalog call keelie's API. Each call carries a
// token of the sdk_credential from your signup: it may report usage and read
// your products, and nothing else. [NewSDKCredential] mints that token at your
// issuer with the client credentials grant, keeps it until shortly before it
// expires, and mints again on a 401.
//
// The SDK holds no secret of its own. Read the client id and the secret from the
// environment, never from source code. Never give it your admin credential.
// With an [SDKKeyPair] there is no secret: each mint signs a new assertion with
// your private key (private_key_jwt, RFC 7523).

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// KeelieClient sends one request to keelie's API, with the auth of a
// credential. path is keelie's path, such as /usage-events:report; the base URL
// and the auth are the client's own. The caller closes the response body.
//
// [NewSDKCredential] makes one. A test can give a [KeelieFunc].
type KeelieClient interface {
	Send(ctx context.Context, method, path string, header http.Header, body []byte) (*http.Response, error)
}

// KeelieFunc is a function that is a [KeelieClient].
type KeelieFunc func(ctx context.Context, method, path string, header http.Header, body []byte) (*http.Response, error)

// Send calls f.
func (f KeelieFunc) Send(ctx context.Context, method, path string, header http.Header, body []byte) (*http.Response, error) {
	return f(ctx, method, path, header, body)
}

// SDKCredentialTimeout is how long a call to keelie, or to the token endpoint,
// may take unless you set another.
const SDKCredentialTimeout = 10 * time.Second

// SDKCredentialOptions are the options of [NewSDKCredential].
type SDKCredentialOptions struct {
	// KeelieURL is the address of keelie: KEELIE_URL.
	KeelieURL string
	// TokenURL is the token endpoint of keelie's issuer: KEELIE_TOKEN_URL.
	TokenURL string
	// ClientID is sdk_credential.client_id from the signup answer, or the client
	// id of a key pair.
	ClientID string
	// ClientSecret is sdk_credential.client_secret from the signup answer. The
	// options print it as REDACTED, with every verb of fmt. Give this or
	// KeyPair, not both.
	ClientSecret string
	// KeyPair is the key pair of a credential that has no secret. Give this or
	// ClientSecret, not both.
	KeyPair *SDKKeyPair
	// Timeout bounds a call that has no deadline of its own.
	// [SDKCredentialTimeout] when zero.
	Timeout time.Duration
	// HTTPClient sends the requests. The SDK sends with a copy of it that
	// follows no redirect, whatever its CheckRedirect: a 307 or 308 of the
	// token request would send the client secret on to the new address. The
	// client you give is not changed. By default a new http.Client.
	HTTPClient *http.Client
}

// SDKKeyPair signs in with a key pair, with no client secret. keelie holds the
// public key only. It prints the private key as REDACTED, with every verb of fmt.
type SDKKeyPair struct {
	// PrivateKeyPEM is the private key as PEM: EC P-256, or RSA of 2048 bits or
	// more.
	PrivateKeyPEM []byte
	// Audience is the issuer of the realm of TokenURL, as its discovery document
	// names it.
	Audience string
	// KeyID is the kid of the public key you gave keelie. "k1" when empty.
	KeyID string
}

// SDKCredential is a [KeelieClient] that sends a token of your SDK credential
// with each request. It is safe for concurrent use. It prints its URLs and its
// client id only, never the secret or a token, with every verb of fmt.
type SDKCredential struct {
	base     string
	token    string // the token endpoint
	clientID string
	// secret holds the client secret and the token, behind a pointer: fmt
	// prints a pointer below the top as its address, even where it falls back
	// from a verb and skips Format.
	secret  *credentialSecret
	timeout time.Duration
	client  *http.Client

	mu        sync.Mutex
	expiresAt time.Time
	minting   *mintCall
}

type credentialSecret struct {
	form   string           // the token request's body, with the client secret if there is one
	signer *assertionSigner // nil with a client secret
	access string           // the token in hand, under SDKCredential.mu
}

type mintCall struct {
	done chan struct{}
	err  error
}

// NewSDKCredential makes the client. KeelieURL, TokenURL and ClientID are
// required, and one of ClientSecret and KeyPair.
//
// KeelieURL and TokenURL must be https: the client secret goes to the one, and
// a token of it to the other. Plain http is allowed only for localhost,
// 127.0.0.1 and [::1], for local development. Any other URL is an error.
func NewSDKCredential(opts SDKCredentialOptions) (*SDKCredential, error) {
	if opts.KeelieURL == "" || opts.TokenURL == "" || opts.ClientID == "" {
		return nil, errors.New("keelie: KeelieURL, TokenURL and ClientID are required")
	}
	if (opts.ClientSecret == "") == (opts.KeyPair == nil) {
		return nil, errors.New("keelie: give ClientSecret or KeyPair, and not both")
	}
	if err := secureURL("KeelieURL", opts.KeelieURL); err != nil {
		return nil, err
	}
	if err := secureURL("TokenURL", opts.TokenURL); err != nil {
		return nil, err
	}
	// The order of Python's and Node's form, so that the two read the same.
	secret := &credentialSecret{form: "grant_type=client_credentials&client_id=" + url.QueryEscape(opts.ClientID)}
	if opts.KeyPair == nil {
		secret.form += "&client_secret=" + url.QueryEscape(opts.ClientSecret)
	} else {
		signer, err := newAssertionSigner(opts.ClientID, *opts.KeyPair)
		if err != nil {
			return nil, err
		}
		secret.signer = signer
	}
	c := &SDKCredential{
		base:     strings.TrimRight(opts.KeelieURL, "/"),
		token:    opts.TokenURL,
		clientID: opts.ClientID,
		timeout:  opts.Timeout,
		client:   &http.Client{},
		secret:   secret,
	}
	if c.timeout <= 0 {
		c.timeout = SDKCredentialTimeout
	}
	if opts.HTTPClient != nil {
		// A copy: the client is the caller's, and may send other requests.
		*c.client = *opts.HTTPClient
	}
	c.client.CheckRedirect = noRedirect
	return c, nil
}

// Send sends one request to keelie with a fresh token. On a 401 it mints a new
// token and sends the request once more.
func (c *SDKCredential) Send(ctx context.Context, method, path string, header http.Header, body []byte) (*http.Response, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		resp, err := c.send(ctx, method, path, header, body)
		if err != nil {
			cancel()
			return nil, err
		}
		resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
		return resp, nil
	}
	return c.send(ctx, method, path, header, body)
}

func (c *SDKCredential) send(ctx context.Context, method, path string, header http.Header, body []byte) (*http.Response, error) {
	token, err := c.fresh(ctx, false, "")
	if err != nil {
		return nil, err
	}
	resp, err := c.request(ctx, method, path, header, body, token)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	drain(resp.Body)
	resp.Body.Close()
	if token, err = c.fresh(ctx, true, token); err != nil {
		return nil, err
	}
	return c.request(ctx, method, path, header, body, token)
}

func (c *SDKCredential) request(ctx context.Context, method, path string, header http.Header, body []byte, token string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for name, values := range header {
		req.Header[name] = append([]string(nil), values...)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return do(c.client, req)
}

// fresh gives a token that has not expired. With force, it mints a new one,
// unless another caller already replaced the token that was refused. Every
// caller waits on the same mint.
func (c *SDKCredential) fresh(ctx context.Context, force bool, refused string) (string, error) {
	c.mu.Lock()
	stale := c.secret.access == "" || (force && c.secret.access == refused) || !time.Now().Before(c.expiresAt)
	if c.minting == nil && stale {
		c.minting = &mintCall{done: make(chan struct{})}
		// The mint runs on its own, so that a caller that goes away does not
		// fail it for the others.
		go c.mint(c.minting)
	}
	call := c.minting
	token := c.secret.access
	c.mu.Unlock()
	if call == nil {
		return token, nil
	}
	select {
	case <-call.done:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if call.err != nil {
		return "", call.err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.secret.access, nil
}

func (c *SDKCredential) mint(call *mintCall) {
	token, lifetime, err := c.safeMintToken()
	c.mu.Lock()
	if err == nil {
		c.secret.access = token
		// Mint again before the token expires.
		c.expiresAt = time.Now().Add(time.Duration(max(lifetime-30, lifetime/2) * float64(time.Second)))
	}
	call.err = err
	c.minting = nil
	c.mu.Unlock()
	close(call.done)
}

// safeMintToken is mintToken, with a panic as an error: every caller waits on
// the mint, and it runs in a goroutine of its own.
func (c *SDKCredential) safeMintToken() (token string, lifetime float64, err error) {
	defer func() {
		if recover() != nil {
			token, lifetime, err = "", 0, errClientPanic
		}
	}()
	return c.mintToken()
}

func (c *SDKCredential) mintToken() (string, float64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	form := c.secret.form
	if c.secret.signer != nil {
		assertion, err := c.secret.signer.sign()
		if err != nil {
			return "", 0, &fetchError{"assertion"}
		}
		form += "&client_assertion_type=" + url.QueryEscape("urn:ietf:params:oauth:client-assertion-type:jwt-bearer") +
			"&client_assertion=" + assertion
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.token, strings.NewReader(form))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := do(c.client, req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		drain(resp.Body)
		// The log names a refused mint, such as a rotated client secret,
		// apart from a network error.
		return "", 0, &fetchError{fmt.Sprintf("token_status %d", resp.StatusCode)}
	}
	body, err := readBody(resp.Body)
	if err != nil {
		return "", 0, err
	}
	var answer struct {
		AccessToken *string  `json:"access_token"`
		ExpiresIn   *float64 `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &answer); err != nil || answer.AccessToken == nil || answer.ExpiresIn == nil {
		return "", 0, &fetchError{"token"}
	}
	return *answer.AccessToken, *answer.ExpiresIn, nil
}

// assertionSigner signs the assertion of each mint (RFC 7523).
type assertionSigner struct {
	header   string // encoded
	clientID string
	audience string
	key      crypto.Signer
}

func newAssertionSigner(clientID string, pair SDKKeyPair) (*assertionSigner, error) {
	if pair.Audience == "" {
		return nil, errors.New("keelie: KeyPair.Audience is required: the issuer of TokenURL")
	}
	key, err := parsePrivateKey(pair.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}
	var alg string
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve == elliptic.P256() {
			alg = "ES256"
		}
	case *rsa.PrivateKey:
		if k.N.BitLen() >= 2048 {
			alg = "RS256"
		}
	}
	if alg == "" {
		return nil, errors.New("keelie: KeyPair.PrivateKeyPEM must be EC P-256, or RSA of 2048 bits or more")
	}
	kid := pair.KeyID
	if kid == "" {
		kid = "k1"
	}
	header, err := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	if err != nil {
		return nil, err
	}
	return &assertionSigner{
		header:   base64.RawURLEncoding.EncodeToString(header),
		clientID: clientID,
		audience: pair.Audience,
		key:      key,
	}, nil
}

// parsePrivateKey reads the first private key of the PEM. Its errors never
// quote the key.
func parsePrivateKey(data []byte) (crypto.Signer, error) {
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		var key any
		var err error
		switch block.Type {
		case "PRIVATE KEY":
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			key, err = x509.ParseECPrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		default:
			// Such as the EC PARAMETERS that openssl writes before the key.
			continue
		}
		if signer, ok := key.(crypto.Signer); ok && err == nil {
			return signer, nil
		}
		break
	}
	return nil, errors.New("keelie: KeyPair.PrivateKeyPEM is not a private key in PEM")
}

func (s *assertionSigner) sign() (string, error) {
	now := time.Now().Unix()
	claims, err := json.Marshal(map[string]any{
		"iss": s.clientID,
		"sub": s.clientID,
		"aud": s.audience,
		// New for each mint: the issuer refuses an assertion it has seen.
		"jti": uuid4(),
		"iat": now,
		"exp": now + 60,
	})
	if err != nil {
		return "", err
	}
	signed := s.header + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signed))
	var signature []byte
	switch k := s.key.(type) {
	case *ecdsa.PrivateKey:
		// A JWS holds r and s at a fixed length each, not the ASN.1 of Sign.
		r, v, err := ecdsa.Sign(rand.Reader, k, digest[:])
		if err != nil {
			return "", err
		}
		signature = make([]byte, 64)
		r.FillBytes(signature[:32])
		v.FillBytes(signature[32:])
	default:
		signature, err = s.key.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return "", err
		}
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// redacted is what the SDK prints for a secret.
const redacted = "REDACTED"

// String is the options with the client secret as REDACTED.
func (o SDKCredentialOptions) String() string {
	return fmt.Sprintf("{KeelieURL:%s TokenURL:%s ClientID:%s ClientSecret:%s KeyPair:%v Timeout:%s HTTPClient:%p}",
		o.KeelieURL, o.TokenURL, o.ClientID, hide(o.ClientSecret), o.KeyPair, o.Timeout, o.HTTPClient)
}

// GoString is the options as Go syntax, with the client secret as REDACTED.
func (o SDKCredentialOptions) GoString() string {
	return fmt.Sprintf("keelie.SDKCredentialOptions{KeelieURL:%q, TokenURL:%q, ClientID:%q, ClientSecret:%q, KeyPair:%#v, Timeout:%d, HTTPClient:%p}",
		o.KeelieURL, o.TokenURL, o.ClientID, hide(o.ClientSecret), o.KeyPair, int64(o.Timeout), o.HTTPClient)
}

// Format prints the options with every verb of fmt, and never the secret: %#v
// is GoString, every other verb is String.
func (o SDKCredentialOptions) Format(f fmt.State, verb rune) { formatSafe(f, verb, o) }

// String is the key pair with the private key as REDACTED.
func (p SDKKeyPair) String() string {
	return fmt.Sprintf("{PrivateKeyPEM:%s Audience:%s KeyID:%s}", hide(string(p.PrivateKeyPEM)), p.Audience, p.KeyID)
}

// GoString is the key pair as Go syntax, with the private key as REDACTED.
func (p SDKKeyPair) GoString() string {
	return fmt.Sprintf("keelie.SDKKeyPair{PrivateKeyPEM:%q, Audience:%q, KeyID:%q}", hide(string(p.PrivateKeyPEM)), p.Audience, p.KeyID)
}

// Format prints the key pair with every verb of fmt, and never the private key.
func (p SDKKeyPair) Format(f fmt.State, verb rune) { formatSafe(f, verb, p) }

// String is the credential's URLs and client id. It never holds the secret or a token.
func (c *SDKCredential) String() string {
	if c == nil {
		return "<nil>"
	}
	return fmt.Sprintf("&{KeelieURL:%s TokenURL:%s ClientID:%s}", c.base, c.token, c.clientID)
}

// GoString is String as Go syntax.
func (c *SDKCredential) GoString() string {
	if c == nil {
		return "(*keelie.SDKCredential)(nil)"
	}
	return fmt.Sprintf("&keelie.SDKCredential{KeelieURL:%q, TokenURL:%q, ClientID:%q}", c.base, c.token, c.clientID)
}

// Format prints the credential with every verb of fmt, and never the secret
// or a token: %#v is GoString, every other verb is String.
func (c *SDKCredential) Format(f fmt.State, verb rune) { formatSafe(f, verb, c) }

type printable interface {
	fmt.Stringer
	fmt.GoStringer
}

func formatSafe(f fmt.State, verb rune, p printable) {
	if verb == 'v' && f.Flag('#') {
		_, _ = io.WriteString(f, p.GoString())
		return
	}
	_, _ = io.WriteString(f, p.String())
}

func hide(secret string) string {
	if secret == "" {
		return ""
	}
	return redacted
}

// cancelOnClose ends the call's own timeout when the body is closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}
