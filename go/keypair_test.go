package keelie

import (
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
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"

	tk "github.com/apiable/keelie-sdk/go/internal/testkit"
)

func pemOf(t *testing.T, kind string, der []byte, err error) []byte {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func TestTheSDKCredentialSignsInWithAKeyPair(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, ecErr := x509.MarshalPKCS8PrivateKey(ec)
	sec1, sec1Err := x509.MarshalECPrivateKey(ec)
	rsDER, rsErr := x509.MarshalPKCS8PrivateKey(rs)
	// openssl ecparam writes the parameters before the key.
	params := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{6, 0}})

	for name, c := range map[string]struct {
		pem      []byte
		alg, kid string
	}{
		"EC PKCS8":  {pemOf(t, "PRIVATE KEY", ecDER, ecErr), "ES256", ""},
		"EC SEC1":   {append(params, pemOf(t, "EC PRIVATE KEY", sec1, sec1Err)...), "ES256", "k2"},
		"RSA PKCS8": {pemOf(t, "PRIVATE KEY", rsDER, rsErr), "RS256", ""},
		"RSA PKCS1": {pemOf(t, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rs), nil), "RS256", ""},
	} {
		t.Run(name, func(t *testing.T) {
			var forms []url.Values
			client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/token" {
					return tk.Response(401, nil), nil
				}
				body, _ := io.ReadAll(r.Body)
				form, err := url.ParseQuery(string(body))
				if err != nil {
					t.Error(err)
				}
				forms = append(forms, form)
				return tk.JSON(200, map[string]any{"access_token": "token", "expires_in": 300}), nil
			})}
			keelie, err := NewSDKCredential(SDKCredentialOptions{
				KeelieURL: "https://keelie.example", TokenURL: "https://issuer.example.com/token", ClientID: "sdk",
				KeyPair: &SDKKeyPair{PrivateKeyPEM: c.pem, Audience: tk.Issuer, KeyID: c.kid}, HTTPClient: client,
			})
			if err != nil {
				t.Fatal(err)
			}
			// The 401 mints a second time.
			resp, err := keelie.Send(context.Background(), http.MethodGet, "/ai-catalog", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if len(forms) != 2 {
				t.Fatalf("minted %d times", len(forms))
			}
			ids := map[string]bool{}
			for _, form := range forms {
				if form.Get("client_id") != "sdk" || form.Has("client_secret") ||
					form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
					t.Fatalf("form %v", form)
				}
				parts := strings.Split(form.Get("client_assertion"), ".")
				if len(parts) != 3 {
					t.Fatalf("%d parts", len(parts))
				}
				var raw [3][]byte
				for i, part := range parts {
					if raw[i], err = base64.RawURLEncoding.DecodeString(part); err != nil {
						t.Fatal(err)
					}
				}
				digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
				if c.alg == "ES256" {
					if len(raw[2]) != 64 || !ecdsa.Verify(&ec.PublicKey, digest[:], new(big.Int).SetBytes(raw[2][:32]), new(big.Int).SetBytes(raw[2][32:])) {
						t.Fatal("the EC signature does not verify")
					}
				} else if err := rsa.VerifyPKCS1v15(&rs.PublicKey, crypto.SHA256, digest[:], raw[2]); err != nil {
					t.Fatal(err)
				}
				var header map[string]string
				var claims struct {
					Iss, Sub, Aud, Jti string
					Iat, Exp           int64
				}
				if json.Unmarshal(raw[0], &header) != nil || json.Unmarshal(raw[1], &claims) != nil {
					t.Fatal("not JSON")
				}
				kid := c.kid
				if kid == "" {
					kid = "k1"
				}
				if header["alg"] != c.alg || header["kid"] != kid {
					t.Fatalf("header %v", header)
				}
				if claims.Iss != "sdk" || claims.Sub != "sdk" || claims.Aud != tk.Issuer || claims.Exp-claims.Iat != 60 {
					t.Fatalf("claims %+v", claims)
				}
				ids[claims.Jti] = true
			}
			if len(ids) != 2 {
				t.Fatal("an assertion was used twice")
			}
		})
	}
}

func TestAKeyPairTheSDKCannotSignWithIsAnError(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, err := x509.MarshalPKCS8PrivateKey(p256)
	good := pemOf(t, "PRIVATE KEY", der, err)
	der, err = x509.MarshalPKCS8PrivateKey(p384)
	wrongCurve := pemOf(t, "PRIVATE KEY", der, err)

	for name, c := range map[string]struct {
		secret string
		pair   *SDKKeyPair
	}{
		"neither":     {"", nil},
		"both":        {"s3cret", &SDKKeyPair{PrivateKeyPEM: good, Audience: tk.Issuer}},
		"no audience": {"", &SDKKeyPair{PrivateKeyPEM: good}},
		"P-384":       {"", &SDKKeyPair{PrivateKeyPEM: wrongCurve, Audience: tk.Issuer}},
		"not a key":   {"", &SDKKeyPair{PrivateKeyPEM: []byte("not-a-key"), Audience: tk.Issuer}},
	} {
		_, err := NewSDKCredential(SDKCredentialOptions{
			KeelieURL: "https://keelie.example", TokenURL: "https://issuer.example.com/token", ClientID: "sdk",
			ClientSecret: c.secret, KeyPair: c.pair,
		})
		if err == nil || strings.Contains(err.Error(), "not-a-key") {
			t.Errorf("%s: %v", name, err)
		}
	}

	pair := SDKKeyPair{PrivateKeyPEM: good, Audience: tk.Issuer, KeyID: "k1"}
	options := SDKCredentialOptions{ClientID: "sdk", KeyPair: &pair}
	line := strings.Split(string(good), "\n")[1]
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"} {
		for _, value := range []any{pair, &pair, options, &options} {
			out := fmt.Sprintf(verb, value)
			if strings.Contains(out, line) || strings.Contains(out, fmt.Sprintf("%x", good)) || !strings.Contains(out, redacted) {
				t.Errorf("%s of %T: %s", verb, value, out)
			}
		}
	}
}
