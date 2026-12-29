# frozen_string_literal: true

require "json"
require "openssl"
require "securerandom"

module Keelie
  # Sign in with a key pair, with no client secret. keelie holds the public key only.
  #
  # Each {#assertion} is new: the issuer refuses one it has seen (+private_key_jwt+,
  # RFC 7523).
  class SdkKeyPair
    LIFETIME_SECONDS = 60

    # +private_key+ is the private key as PEM text: EC P-256, or RSA of 2048 bits or
    # more. +audience+ is the +issuer+ of the realm of +token_url+, as its discovery
    # document names it. +key_id+ is the +kid+ of the public key you gave keelie.
    #
    # Raises ArgumentError for a key of another kind.
    def initialize(private_key:, audience:, key_id: "k1")
      raise ArgumentError, "audience is required: the issuer of token_url" unless text?(audience)
      raise ArgumentError, "key_id must be a String with text in it" unless text?(key_id)

      @key, @alg = SdkKeyPair.signing_key(private_key)
      @audience = audience
      @key_id = key_id
    end

    # A newly signed assertion that +client_id+ is the client.
    #
    # @api private
    def assertion(client_id)
      now = Time.now.to_i
      claims = { iss: client_id, sub: client_id, aud: @audience, jti: SecureRandom.uuid, iat: now,
                 exp: now + LIFETIME_SECONDS }
      input = [{ alg: @alg, kid: @key_id, typ: "JWT" }, claims].map { encode(JSON.generate(_1)) }.join(".")
      signature = @key.sign("SHA256", input)
      signature = SdkKeyPair.raw(signature) if @alg == "ES256"
      "#{input}.#{encode(signature)}"
    end

    # Never the private key.
    def inspect = "#<#{self.class.name} #{@alg} #{@key_id}>"

    # The key, and the algorithm it signs with.
    #
    # @api private
    def self.signing_key(pem)
      key =
        begin
          # The empty passphrase keeps OpenSSL from asking the terminal for one.
          OpenSSL::PKey.read(pem, "")
        rescue OpenSSL::PKey::PKeyError, TypeError, ArgumentError
          nil
        end
      # Raised out here, so that the parser's own error is not its cause: it could quote
      # what it was given.
      raise ArgumentError, "private_key is not a private key in PEM" if key.nil? || !private?(key)
      return [key, "ES256"] if key.is_a?(OpenSSL::PKey::EC) && key.group.curve_name == "prime256v1"
      return [key, "RS256"] if key.is_a?(OpenSSL::PKey::RSA) && key.n.num_bits >= 2048

      raise ArgumentError, "private_key must be EC P-256, or RSA of 2048 bits or more"
    end

    # The signature as a JWT carries it: r and s, 32 bytes each. OpenSSL writes them in DER.
    #
    # @api private
    def self.raw(der)
      OpenSSL::ASN1.decode(der).value.map { _1.value.to_s(2).rjust(32, "\0") }.join
    end

    def self.private?(key) = !key.respond_to?(:private?) || key.private?
    private_class_method :private?

    private

    def text?(value) = value.is_a?(String) && !value.empty?
    def encode(bytes) = [bytes].pack("m0").tr("+/", "-_").delete("=")
  end
end
