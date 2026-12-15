require "json"
require "jwt"
require "jwt/jwks"
require "random/secure"
require "redis"
require "uri"
require "placeos-models"
require "./outbound_http"

module PlaceOS::Auth
  # Platform "Sign in with Google / Microsoft" for tenants that have no OAuth
  # strategy of their own (self-service tenants).
  #
  # PlaceOS owns one Google app and one multi-tenant Entra app. Neither IdP
  # accepts wildcard redirect URIs, so every tenant shares one callback on
  # `PLATFORM_SSO_HOST`, which relays the verified identity back to the
  # tenant's host as a single-use ticket:
  #
  #   1. tenant `/auth/platform/:provider` stores a state in Redis
  #   2. `PLATFORM_SSO_HOST/auth/platform/callback` redeems the state,
  #      verifies the id_token and checks the authority's restriction, then
  #      stores a ticket in Redis
  #   3. tenant `/auth/platform/complete` redeems the ticket and signs in
  #
  # Each authority opts in through `internals["platform_sso"]`:
  #
  #   {"google": {"hosted_domains": ["acme.com"]}, "microsoft": {"tenants": ["<tid>"]}}
  #
  # A provider is enabled only when its list is present and non-empty.
  module Utils::PlatformSSO
    extend self

    Log = ::PlaceOS::Auth::Log.for(self)

    STATE_TTL     = 10.minutes
    TICKET_TTL    = 60.seconds
    STATE_PREFIX  = "auth/platform_sso/state/"
    TICKET_PREFIX = "auth/platform_sso/ticket/"
    INTERNALS_KEY = "platform_sso"

    class Error < ::Exception
    end

    # Kept between the tenant's kickoff and the platform callback. `binding`
    # is also kept in the tenant session, so a ticket can only be completed
    # by the browser that started the sign in.
    record State, authority_id : String, provider : String, nonce : String, continue : String, binding : String do
      include JSON::Serializable
    end

    # Relays a verified identity from the platform callback to the tenant.
    record Ticket, authority_id : String, provider : String, subject : String, email : String, name : String, continue : String, binding : String do
      include JSON::Serializable
    end

    # A verified sign in: the identity plus the claim the authority's
    # restriction is checked against (Google `hd`, Microsoft `tid`).
    record Identity, subject : String, email : String, name : String, restriction : String?

    abstract class Provider
      getter client_id : String
      getter client_secret : String

      def initialize(@client_id, @client_secret)
      end

      abstract def id : String
      abstract def authorize_endpoint : String
      abstract def token_endpoint : String

      # The `internals["platform_sso"][id]` key listing what may sign in.
      abstract def restriction_key : String

      # The issuer whose discovery document vouches for the token. Decided
      # from configuration, the token only selects a Microsoft tenant.
      abstract def pinned_issuer(unverified : JSON::Any) : String

      # Whether a verified `iss` belongs to this provider.
      abstract def issuer?(issuer : String, claims : JSON::Any) : Bool

      abstract def identity(claims : JSON::Any) : Identity

      def authorize_url(redirect_uri : String, state : String, nonce : String) : String
        params = URI::Params.build do |form|
          form.add "client_id", client_id
          form.add "response_type", "code"
          form.add "redirect_uri", redirect_uri
          form.add "scope", "openid email profile"
          form.add "state", state
          form.add "nonce", nonce
          form.add "prompt", "select_account"
        end
        "#{authorize_endpoint}?#{params}"
      end

      # Exchanges the authorization code for the id_token.
      def exchange(code : String, redirect_uri : String) : String
        uri = URI.parse(token_endpoint)
        form = URI::Params.build do |params|
          params.add "grant_type", "authorization_code"
          params.add "code", code
          params.add "redirect_uri", redirect_uri
          params.add "client_id", client_id
          params.add "client_secret", client_secret
        end
        client = OutboundHTTP.client(uri, 5.seconds, 10.seconds)
        begin
          response = client.post(uri.request_target, headers: HTTP::Headers{"Accept" => "application/json"}, form: form)
        ensure
          client.close
        end
        raise Error.new("#{id} token endpoint returned #{response.status_code}") unless response.success?
        JSON.parse(response.body)["id_token"]?.try(&.as_s?) || raise Error.new("#{id} returned no id_token")
      end
    end

    class Google < Provider
      ISSUER  = "https://accounts.google.com"
      ISSUERS = {ISSUER, "accounts.google.com"}

      def id : String
        "google"
      end

      def authorize_endpoint : String
        "https://accounts.google.com/o/oauth2/v2/auth"
      end

      def token_endpoint : String
        "https://oauth2.googleapis.com/token"
      end

      def restriction_key : String
        "hosted_domains"
      end

      def pinned_issuer(unverified : JSON::Any) : String
        ISSUER
      end

      def issuer?(issuer : String, claims : JSON::Any) : Bool
        ISSUERS.includes?(issuer)
      end

      def identity(claims : JSON::Any) : Identity
        # Workspace addresses are always verified, refuse anything else
        verified = claims["email_verified"]?.try { |value| value.as_bool? || value.as_s? == "true" }
        raise Error.new("google email is not verified") unless verified
        Identity.new(
          subject: PlatformSSO.claim(claims, "sub"),
          email: PlatformSSO.claim(claims, "email"),
          name: claims["name"]?.try(&.as_s?) || "",
          restriction: claims["hd"]?.try(&.as_s?),
        )
      end
    end

    class Microsoft < Provider
      ISSUER = %r{\Ahttps://login\.microsoftonline\.com/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/v2\.0\z}

      def id : String
        "microsoft"
      end

      # work and school accounts only
      def authorize_endpoint : String
        "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize"
      end

      def token_endpoint : String
        "https://login.microsoftonline.com/organizations/oauth2/v2.0/token"
      end

      def restriction_key : String
        "tenants"
      end

      # `organizations` tokens are issued by the user's own tenant
      def pinned_issuer(unverified : JSON::Any) : String
        issuer = unverified["iss"]?.try(&.as_s?) || ""
        raise Error.new("unexpected issuer #{issuer.inspect}") unless issuer?(issuer, unverified)
        issuer
      end

      def issuer?(issuer : String, claims : JSON::Any) : Bool
        match = ISSUER.match(issuer)
        !!match && match[1] == claims["tid"]?.try(&.as_s?)
      end

      def identity(claims : JSON::Any) : Identity
        email = claims["email"]?.try(&.as_s?).presence || PlatformSSO.claim(claims, "preferred_username")
        Identity.new(
          subject: PlatformSSO.claim(claims, "oid"),
          email: email,
          name: claims["name"]?.try(&.as_s?) || "",
          restriction: PlatformSSO.claim(claims, "tid"),
        )
      end
    end

    # ---- configuration ------------------------------------------------

    class_property sso_host : String? = PLATFORM_SSO_HOST

    # The providers with credentials configured.
    class_property providers : Hash(String, Provider) do
      configured = {} of String => Provider
      if (id = PLATFORM_GOOGLE_CLIENT_ID) && (secret = PLATFORM_GOOGLE_CLIENT_SECRET)
        configured["google"] = Google.new(id, secret)
      end
      if (id = PLATFORM_MICROSOFT_CLIENT_ID) && (secret = PLATFORM_MICROSOFT_CLIENT_SECRET)
        configured["microsoft"] = Microsoft.new(id, secret)
      end
      configured
    end

    def redirect_uri : String
      "https://#{sso_host}/auth/platform/callback"
    end

    def sso_host?(hostname : String?) : Bool
      host = sso_host
      !!host && !!hostname && hostname.downcase == host.downcase
    end

    # The hosted domains / tenants `authority` admits for `provider`.
    def allowed(authority : ::PlaceOS::Model::Authority, provider : Provider) : Array(String)
      list = authority.internals[INTERNALS_KEY]?.try(&.[provider.id]?).try(&.[provider.restriction_key]?).try(&.as_a?)
      return [] of String unless list
      list.compact_map(&.as_s?.try(&.strip.downcase.presence))
    rescue
      # malformed configuration enables nothing
      [] of String
    end

    def enabled?(authority : ::PlaceOS::Model::Authority, provider : Provider) : Bool
      !sso_host.nil? && !REDIS_URL.presence.nil? && !allowed(authority, provider).empty?
    end

    def enabled_providers(authority : ::PlaceOS::Model::Authority) : Array(Provider)
      providers.values.select { |provider| enabled?(authority, provider) }
    end

    # ---- id_token -----------------------------------------------------

    # Discovery documents and JWKS, cached by the shard.
    class_property jwks : JWT::JWKS { JWT::JWKS.new }

    # Verifies an id_token's signature against the keys published by the
    # provider's pinned issuer, then its issuer, audience, expiry and nonce.
    def verify(provider : Provider, id_token : String, nonce : String) : Identity
      unverified, header = begin
        JWT.decode(id_token, verify: false, validate: false)
      rescue JWT::Error
        raise Error.new("id_token is not a JWT")
      end

      issuer = provider.pinned_issuer(unverified)
      claims = verify_signature(id_token, header, issuer)

      iss = claims["iss"]?.try(&.as_s?) || ""
      raise Error.new("unexpected issuer #{iss.inspect}") unless provider.issuer?(iss, claims)
      raise Error.new("id_token is not for this application") unless audience?(claims, provider.client_id)
      exp = claims["exp"]?.try(&.as_i64?)
      raise Error.new("id_token has expired") unless exp && Time.unix(exp) > Time.utc - 1.minute
      raise Error.new("id_token nonce does not match") unless claims["nonce"]?.try(&.as_s?) == nonce

      provider.identity(claims)
    end

    private def verify_signature(token : String, header : Hash(String, JSON::Any), issuer : String) : JSON::Any
      unless header["alg"]?.try(&.as_s?) == "RS256"
        raise Error.new("id_token is not RS256 signed")
      end
      kid = header["kid"]?.try(&.as_s?) || raise Error.new("id_token has no kid")

      key = begin
        metadata = jwks.fetch_oidc_metadata(issuer)
        raise Error.new("discovery issuer #{metadata.issuer} is not #{issuer}") unless metadata.issuer == issuer
        jwks.find_key(jwks.fetch_jwks(metadata.jwks_uri), kid) ||
        jwks.find_key(jwks.fetch_jwks(metadata.jwks_uri, force_refresh: true), kid)
      rescue ex : Error
        raise ex
      rescue ex
        raise Error.new("unable to load signing keys for #{issuer}: #{ex.message}")
      end
      raise Error.new("id_token kid #{kid} is not a signing key of #{issuer}") unless key && key.kty == "RSA"

      payload, _ = JWT.decode(token, key.to_pem, JWT::Algorithm::RS256, verify: true, validate: true)
      payload
    rescue ex : JWT::Error
      raise Error.new("id_token failed verification: #{ex.message}")
    end

    def audience?(claims : JSON::Any, client_id : String) : Bool
      case aud = claims["aud"]?.try(&.raw)
      when String then aud == client_id
      when Array  then aud.any? { |value| value.as_s? == client_id }
      else             false
      end
    end

    def claim(claims : JSON::Any, name : String) : String
      claims[name]?.try(&.as_s?).presence || raise Error.new("id_token is missing #{name}")
    end

    def random_token : String
      Random::Secure.urlsafe_base64(32)
    end

    # ---- single use Redis entries -------------------------------------

    def store_state(key : String, state : State) : Nil
      put(STATE_PREFIX + key, state.to_json, STATE_TTL)
    end

    def take_state(key : String) : State?
      take(STATE_PREFIX + key).try { |json| State.from_json(json) }
    end

    def store_ticket(key : String, ticket : Ticket) : Nil
      put(TICKET_PREFIX + key, ticket.to_json, TICKET_TTL)
    end

    def take_ticket(key : String) : Ticket?
      take(TICKET_PREFIX + key).try { |json| Ticket.from_json(json) }
    end

    REDIS_TIMEOUT = 2.seconds

    # A `::Redis` connection is not safe for concurrent use, see `LoginEvents`.
    @@redis : ::Redis? = nil
    @@redis_mutex = Mutex.new

    def redis(& : ::Redis -> T) : T forall T
      @@redis_mutex.synchronize do
        redis = @@redis ||= ::Redis.new(
          url: REDIS_URL.presence || raise(Error.new("REDIS_URL is not configured")),
          connect_timeout: REDIS_TIMEOUT,
          command_timeout: REDIS_TIMEOUT,
        )
        begin
          yield redis
        rescue ex
          redis.close rescue nil
          @@redis = nil
          raise ex
        end
      end
    end

    private def put(key : String, value : String, ttl : Time::Span) : Nil
      redis(&.set(key, value, ex: ttl.total_seconds.to_i))
    end

    # Reads and deletes `key` atomically, so an entry is redeemed once.
    private def take(key : String) : String?
      return if key.size > 256
      result = redis do |client|
        client.multi do |multi|
          multi.get(key)
          multi.del(key)
        end
      end
      result.first?.as?(String)
    end
  end
end
