<?php

declare(strict_types=1);

namespace Keelie;

use Keelie\Internal\Base64Url;
use Keelie\Internal\Uuid;

/**
 * Sign in with a key pair, with no client secret. keelie holds the public key only.
 *
 * Give it to {@see SdkCredential} in place of the client secret. Each token it
 * mints then signs a new assertion with your private key (`private_key_jwt`,
 * RFC 7523).
 *
 * The private key is not a property of the object. `var_dump()`, `var_export()`,
 * `print_r()` and an `(array)` cast do not show it. The object cannot be cloned or
 * serialized.
 */
final class SdkKeyPair
{
    private const LIFETIME_SECONDS = 60;

    /**
     * The private key of each object, outside its properties, so that no dump shows it.
     *
     * @var \WeakMap<self, \OpenSSLAsymmetricKey>|null
     */
    private static ?\WeakMap $keys = null;

    private readonly string $alg;

    /**
     * @param string $privateKey the private key as PEM text: EC P-256, or RSA of 2048 bits or more
     * @param string $audience the `issuer` of the realm of `$tokenUrl`, as its discovery document names it
     * @param string $keyId the `kid` of the public key you gave keelie
     *
     * @throws \InvalidArgumentException for a key of another kind, or an empty value
     */
    public function __construct(
        #[\SensitiveParameter] string $privateKey,
        private readonly string $audience,
        private readonly string $keyId = 'k1',
    ) {
        if ($audience === '') {
            throw new \InvalidArgumentException('audience is required: the issuer of tokenUrl');
        }
        if ($keyId === '') {
            throw new \InvalidArgumentException('keyId must not be empty');
        }
        // PEM text only: openssl also takes a file:// address, which could read another file.
        $key = str_contains($privateKey, '-----BEGIN ') && !str_starts_with($privateKey, 'file://')
            ? openssl_pkey_get_private($privateKey, '')
            : false;
        if ($key === false) {
            // Empty OpenSSL's queue of errors, so that the app does not read this one as its own.
            while (openssl_error_string() !== false) {
            }
            throw new \InvalidArgumentException('privateKey is not a private key in PEM');
        }
        $details = openssl_pkey_get_details($key);
        $type = $details['type'] ?? null;
        $this->alg = match (true) {
            $type === OPENSSL_KEYTYPE_EC && ($details['ec']['curve_name'] ?? null) === 'prime256v1' => 'ES256',
            $type === OPENSSL_KEYTYPE_RSA && $details['bits'] >= 2048 => 'RS256',
            default => throw new \InvalidArgumentException('privateKey must be EC P-256, or RSA of 2048 bits or more'),
        };
        self::$keys ??= new \WeakMap();
        self::$keys[$this] = $key;
    }

    /**
     * A newly signed assertion that `$clientId` is the client. The issuer refuses one it has seen.
     *
     * @internal
     */
    public function assertion(string $clientId, int $now): string
    {
        $flags = JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR;
        $input = Base64Url::encode(json_encode(['alg' => $this->alg, 'kid' => $this->keyId, 'typ' => 'JWT'], $flags))
            . '.' . Base64Url::encode(json_encode([
                'iss' => $clientId,
                'sub' => $clientId,
                'aud' => $this->audience,
                'jti' => Uuid::v4(),
                'iat' => $now,
                'exp' => $now + self::LIFETIME_SECONDS,
            ], $flags));
        $signature = '';
        if (!openssl_sign($input, $signature, self::$keys[$this], OPENSSL_ALGO_SHA256)) {
            throw new \RuntimeException('the private key could not sign');
        }

        return $input . '.' . Base64Url::encode($this->alg === 'ES256' ? self::raw($signature) : $signature);
    }

    /** A copy would have no key. */
    public function __clone()
    {
        throw new \LogicException('an SdkKeyPair cannot be cloned');
    }

    /** @return never */
    public function __serialize(): array
    {
        throw new \LogicException('an SdkKeyPair cannot be serialized');
    }

    /** @param array<mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('an SdkKeyPair cannot be serialized');
    }

    /**
     * The signature as a JWT carries it: r and s, 32 bytes each. OpenSSL writes them in
     * DER: a sequence of two integers, each with its length in one byte for P-256.
     */
    private static function raw(string $der): string
    {
        $raw = '';
        $at = 2;
        for ($i = 0; $i < 2; $i++) {
            $length = ord($der[$at + 1]);
            $raw .= str_pad(ltrim(substr($der, $at + 2, $length), "\0"), 32, "\0", STR_PAD_LEFT);
            $at += 2 + $length;
        }

        return $raw;
    }
}
