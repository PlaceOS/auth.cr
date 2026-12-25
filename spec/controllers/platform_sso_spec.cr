require "../helper"
require "jwt"
require "webmock"

module PlaceOS::Auth
  module PlatformSSOSpec
    alias Claims = Hash(String, String | Int64 | Bool?)
  end

  # Platform Google / Microsoft sign in (`Utils::PlatformSSO`): tenant kickoff,
  # the shared callback on `PLATFORM_SSO_HOST`, and the tenant completing the
  # relayed ticket. The IdPs' discovery documents, keys and token endpoints
  # are stubbed with the spec Entra key pair; Redis is the real one.
  describe PlatformCallbacks, tags: "platform-sso" do
    sso = Utils::PlatformSSO
    sso_host = "login.platform.test"
    google_client = "google-platform-client"
    microsoft_client = "microsoft-platform-client"
    tenant_id = "bc9d5ad8-7518-422b-ac8d-b69429ca4cb9"
    other_tenant_id = "0f2b6a3e-1111-2222-3333-444455556666"
    kid = "spec-entra-key"
    fixtures = File.join(__DIR__, "../fixtures/entra")
    signing_key = File.read(File.join(fixtures, "signing_key.pem"))
    attacker_key = File.read(File.join(fixtures, "attacker_key.pem"))
    google_jwks = "https://www.googleapis.com/oauth2/v3/certs"
    microsoft_jwks = "https://login.microsoftonline.com/common/discovery/v2.0/keys"
    json = HTTP::Headers{"Content-Type" => "application/json"}

    tenant = ->(config : JSON::Any?) {
      authority = ::PlaceOS::Model::Generator.authority
      authority.domain = "tenant-#{Random.rand(999_999)}.example"
      authority.internals = {"platform_sso" => config} of String => JSON::Any if config
      authority.save!
    }

    both = JSON.parse(%({"google": {"hosted_domains": ["Acme.com"]}, "microsoft": {"tenants": ["#{tenant_id}"]}}))
    google_only = JSON.parse(%({"google": {"hosted_domains": ["acme.com"]}}))

    session_cookie = ->(response : HTTP::Client::Response) {
      cookie = response.cookies[SESSION_COOKIE_NAME]? || raise "no session cookie"
      "#{cookie.name}=#{cookie.value}"
    }

    # GET /auth/platform/:provider on the tenant, returns what the IdP is sent
    kickoff = ->(authority : ::PlaceOS::Model::Authority, provider : String, continue : String?) {
      path = "/auth/platform/#{provider}"
      path += "?#{URI::Params.encode({"continue" => continue})}" if continue
      response = client.get(path, headers: HTTP::Headers{"Host" => authority.domain})
      raise "kickoff failed: #{response.status_code} #{response.headers["Location"]?}" unless response.status_code == 303
      location = URI.parse(response.headers["Location"])
      {location: location, params: location.query_params, cookie: session_cookie.call(response)}
    }

    id_token = ->(claims : PlatformSSOSpec::Claims, key : String) {
      claims.reject! { |_name, value| value.nil? }
      JWT.encode(claims, key, JWT::Algorithm::RS256, kid: kid)
    }

    google_claims = ->(nonce : String, overrides : PlatformSSOSpec::Claims) {
      now = Time.utc.to_unix
      claims = PlatformSSOSpec::Claims{
        "iss" => "https://accounts.google.com", "aud" => google_client,
        "sub" => "google-#{Random.rand(999_999)}", "email" => "jane-#{Random.rand(999_999)}@acme.com",
        "email_verified" => true, "hd" => "acme.com", "name" => "Jane Doe",
        "nonce" => nonce, "iat" => now, "exp" => now + 300,
      }
      claims.merge(overrides)
    }

    microsoft_claims = ->(nonce : String, overrides : PlatformSSOSpec::Claims) {
      now = Time.utc.to_unix
      claims = PlatformSSOSpec::Claims{
        "iss" => "https://login.microsoftonline.com/#{tenant_id}/v2.0", "aud" => microsoft_client,
        "tid" => tenant_id, "oid" => UUID.random.to_s, "email" => "sam-#{Random.rand(999_999)}@acme.com",
        "preferred_username" => "sam@acme.com", "name" => "Sam Smith",
        "nonce" => nonce, "iat" => now, "exp" => now + 300,
      }
      claims.merge(overrides)
    }

    # the token endpoints answer with the latest id_token issued
    issued = [] of String

    stub_token = ->(_provider : String, token : String) { issued << token }

    callback = ->(query : String) {
      client.get("/auth/platform/callback?#{query}", headers: HTTP::Headers{"Host" => sso_host})
    }

    # kickoff, then the IdP returning `claims` to the platform callback
    sign_in = ->(authority : ::PlaceOS::Model::Authority, provider : String, claims : Proc(String, PlatformSSOSpec::Claims), key : String) {
      started = kickoff.call(authority, provider, "/app/#/home?x=1")
      stub_token.call(provider, id_token.call(claims.call(started[:params]["nonce"]), key))
      response = callback.call(URI::Params.encode({"code" => "the-code", "state" => started[:params]["state"]}))
      {started: started, response: response}
    }

    ticket_of = ->(response : HTTP::Client::Response) {
      response.status_code.should eq 303
      URI.parse(response.headers["Location"]).query_params["ticket"]
    }

    complete = ->(authority : ::PlaceOS::Model::Authority, ticket : String, cookie : String?) {
      headers = HTTP::Headers{"Host" => authority.domain}
      headers["Cookie"] = cookie if cookie
      client.get("/auth/platform/complete?#{URI::Params.encode({"ticket" => ticket})}", headers: headers)
    }

    refused = ->(response : HTTP::Client::Response, reason : String, host : String?) {
      response.status_code.should eq 302
      origin = host ? "https://#{host}" : ""
      response.headers["Location"].should eq "#{origin}/auth/failure?error=#{reason}"
    }

    before_each do
      WebMock.reset
      WebMock.allow_net_connect = false
      issued.clear
      sso.sso_host = sso_host
      sso.providers = {
        "google"    => Utils::PlatformSSO::Google.new(google_client, "google-secret").as(Utils::PlatformSSO::Provider),
        "microsoft" => Utils::PlatformSSO::Microsoft.new(microsoft_client, "microsoft-secret").as(Utils::PlatformSSO::Provider),
      }
      sso.jwks = JWT::JWKS.new

      {
        "https://accounts.google.com"                         => google_jwks,
        "https://login.microsoftonline.com/#{tenant_id}/v2.0" => microsoft_jwks,
      }.each do |issuer, jwks_uri|
        WebMock.stub(:get, "#{issuer}/.well-known/openid-configuration").to_return(
          status: 200, headers: json, body: {issuer: issuer, jwks_uri: jwks_uri}.to_json,
        )
      end
      {"https://oauth2.googleapis.com/token", "https://login.microsoftonline.com/organizations/oauth2/v2.0/token"}.each do |url|
        WebMock.stub(:post, url).to_return do |_request|
          HTTP::Client::Response.new(200, {id_token: issued.last, token_type: "Bearer"}.to_json, json)
        end
      end
      {google_jwks, microsoft_jwks}.each do |jwks_uri|
        WebMock.stub(:get, jwks_uri).to_return(status: 200, headers: json, body: File.read(File.join(fixtures, "jwks.json")))
      end
    end
    after_each { WebMock.reset }

    describe "routes" do
      it "are not captured by the generic /auth/:provider routes" do
        authority = tenant.call(google_only)

        response = client.get("/auth/platform", headers: HTTP::Headers{"Host" => authority.domain})
        response.status_code.should eq 303
        response.headers["Location"].should eq "/auth/platform/google"

        # `/auth/:provider/callback` would answer 401 "oauth state mismatch"
        client.get("/auth/platform/callback?state=x&code=y", headers: HTTP::Headers{"Host" => authority.domain}).status_code.should eq 404
        refused.call(client.get("/auth/platform/complete?ticket=x", headers: HTTP::Headers{"Host" => authority.domain}), "invalid_ticket", nil)
      end

      it "offers a choice when both providers are enabled" do
        authority = tenant.call(both)
        response = client.get("/auth/platform?continue=%2Fapp%3Fa%3D1%26b%3D2", headers: HTTP::Headers{"Host" => authority.domain})
        response.status_code.should eq 200
        response.headers["Content-Type"].should contain "text/html"
        response.body.should contain %(href="/auth/platform/google?continue=%2Fapp%3Fa%3D1%26b%3D2")
        response.body.should contain %(href="/auth/platform/microsoft?continue=%2Fapp%3Fa%3D1%26b%3D2")
      end

      it "refuses when no provider is enabled" do
        authority = tenant.call(nil)
        refused.call(client.get("/auth/platform", headers: HTTP::Headers{"Host" => authority.domain}), "platform_sso_not_enabled", nil)
      end
    end

    describe "kickoff" do
      it "sends the browser to the IdP with the platform callback, keeping state in Redis" do
        authority = tenant.call(both)
        started = kickoff.call(authority, "microsoft", "https://evil.example/steal")
        started[:location].host.should eq "login.microsoftonline.com"
        started[:location].path.should eq "/organizations/oauth2/v2.0/authorize"
        params = started[:params]
        params["client_id"].should eq microsoft_client
        params["redirect_uri"].should eq "https://#{sso_host}/auth/platform/callback"
        params["nonce"].should_not be_empty

        key = Utils::PlatformSSO::STATE_PREFIX + params["state"]
        sso.redis(&.ttl(key)).should be_close(600, 5)
        state = Utils::PlatformSSO::State.from_json(sso.redis(&.get(key)).not_nil!)
        state.authority_id.should eq authority.id
        state.nonce.should eq params["nonce"]
        # an off-site continue is dropped
        state.continue.should eq "/"
      end

      it "refuses a provider the domain has not enabled, an empty list or an unknown provider" do
        refused.call(client.get("/auth/platform/microsoft", headers: HTTP::Headers{"Host" => tenant.call(google_only).domain}), "provider_not_enabled", nil)
        empty = tenant.call(JSON.parse(%({"google": {"hosted_domains": []}})))
        refused.call(client.get("/auth/platform/google", headers: HTTP::Headers{"Host" => empty.domain}), "provider_not_enabled", nil)
        refused.call(client.get("/auth/platform/github", headers: HTTP::Headers{"Host" => tenant.call(both).domain}), "provider_not_enabled", nil)
      end

      it "refuses a provider without platform credentials" do
        authority = tenant.call(both)
        sso.providers.delete("google")
        refused.call(client.get("/auth/platform/google", headers: HTTP::Headers{"Host" => authority.domain}), "provider_not_enabled", nil)
      end
    end

    describe "Google" do
      it "creates a normal user on first sign in and returns to continue" do
        authority = tenant.call(google_only)
        sub = "google-#{Random.rand(999_999)}"
        email = "new-#{Random.rand(999_999)}@acme.com"
        flow = sign_in.call(authority, "google", ->(nonce : String) { google_claims.call(nonce, PlatformSSOSpec::Claims{"sub" => sub, "email" => email}) }, signing_key)

        location = URI.parse(flow[:response].headers["Location"])
        location.host.should eq authority.domain
        location.path.should eq "/auth/platform/complete"
        ticket = ticket_of.call(flow[:response])
        sso.redis(&.ttl(Utils::PlatformSSO::TICKET_PREFIX + ticket)).should be_close(60, 5)

        response = complete.call(authority, ticket, flow[:started][:cookie])
        response.status_code.should eq 303
        response.headers["Location"].should eq "/app/#/home?x=1"
        response.cookies[SESSION_COOKIE_NAME]?.should_not be_nil
        response.cookies["verified"]?.should_not be_nil

        lookup = ::PlaceOS::Model::UserAuthLookup.find!("auth-#{authority.id}-platform_google-#{sub}")
        user = ::PlaceOS::Model::User.find!(lookup.user_id.not_nil!)
        user.authority_id.should eq authority.id
        user.email.to_s.should eq email
        user.name.should eq "Jane Doe"
        user.sys_admin.should be_false
        user.support.should be_false
      end

      it "refuses an account outside the hosted domains, or without one" do
        authority = tenant.call(google_only)
        {PlatformSSOSpec::Claims{"hd" => "evil.com"}, PlatformSSOSpec::Claims{"hd" => nil}}.each do |overrides|
          flow = sign_in.call(authority, "google", ->(nonce : String) { google_claims.call(nonce, overrides) }, signing_key)
          refused.call(flow[:response], "account_not_permitted", authority.domain)
        end
      end

      it "refuses an unverified email" do
        authority = tenant.call(google_only)
        flow = sign_in.call(authority, "google", ->(nonce : String) { google_claims.call(nonce, PlatformSSOSpec::Claims{"email_verified" => false}) }, signing_key)
        refused.call(flow[:response], "invalid_token", authority.domain)
      end

      it "refuses id_tokens that fail validation" do
        authority = tenant.call(google_only)
        now = Time.utc.to_unix
        {
          "another audience" => {PlatformSSOSpec::Claims{"aud" => "someone-else"}, signing_key},
          "another nonce"    => {PlatformSSOSpec::Claims{"nonce" => "replayed"}, signing_key},
          "expired"          => {PlatformSSOSpec::Claims{"exp" => now - 3600}, signing_key},
          "foreign issuer"   => {PlatformSSOSpec::Claims{"iss" => "https://evil.example"}, signing_key},
          "forged signature" => {PlatformSSOSpec::Claims.new, attacker_key},
        }.each do |reason, (overrides, key)|
          flow = sign_in.call(authority, "google", ->(nonce : String) { google_claims.call(nonce, overrides) }, key)
          flow[:response].headers["Location"].should eq("https://#{authority.domain}/auth/failure?error=invalid_token"), reason
        end
      end

      it "refuses when the token endpoint fails or the IdP reports an error" do
        authority = tenant.call(google_only)
        started = kickoff.call(authority, "google", nil)
        WebMock.reset
        WebMock.stub(:post, "https://oauth2.googleapis.com/token").to_return(status: 400, body: %({"error":"invalid_grant"}))
        refused.call(callback.call("code=c&state=#{started[:params]["state"]}"), "invalid_token", authority.domain)

        started = kickoff.call(authority, "google", nil)
        refused.call(callback.call("error=access_denied&state=#{started[:params]["state"]}"), "access_denied", authority.domain)
      end
    end

    describe "Microsoft" do
      it "links an existing user with the same email and keeps their roles" do
        authority = tenant.call(both)
        admin = ::PlaceOS::Model::Generator.user(authority, admin: true)
        admin.email = ::PlaceOS::Model::Email.new("admin-#{Random.rand(999_999)}@acme.com")
        admin.save!
        oid = UUID.random.to_s

        flow = sign_in.call(authority, "microsoft", ->(nonce : String) { microsoft_claims.call(nonce, PlatformSSOSpec::Claims{"oid" => oid, "email" => admin.email.to_s}) }, signing_key)
        response = complete.call(authority, ticket_of.call(flow[:response]), flow[:started][:cookie])
        response.status_code.should eq 303

        lookup = ::PlaceOS::Model::UserAuthLookup.find!("auth-#{authority.id}-platform_microsoft-#{oid}")
        lookup.user_id.should eq admin.id
        ::PlaceOS::Model::User.find!(admin.id.as(String)).sys_admin.should be_true
        ::PlaceOS::Model::User.where(authority_id: authority.id.as(String)).count.should eq 1
      end

      it "refuses a tenant that is not listed" do
        authority = tenant.call(both)
        issuer = "https://login.microsoftonline.com/#{other_tenant_id}/v2.0"
        WebMock.stub(:get, "#{issuer}/.well-known/openid-configuration").to_return(
          status: 200, headers: json, body: {issuer: issuer, jwks_uri: microsoft_jwks}.to_json,
        )
        flow = sign_in.call(authority, "microsoft", ->(nonce : String) { microsoft_claims.call(nonce, PlatformSSOSpec::Claims{"iss" => issuer, "tid" => other_tenant_id}) }, signing_key)
        refused.call(flow[:response], "account_not_permitted", authority.domain)
      end

      it "refuses an issuer that does not name the token's tenant, or is not Microsoft's" do
        authority = tenant.call(both)
        {
          PlatformSSOSpec::Claims{"tid" => other_tenant_id},
          PlatformSSOSpec::Claims{"iss" => "https://evil.example/#{tenant_id}/v2.0"},
          PlatformSSOSpec::Claims{"iss" => "https://accounts.google.com"},
        }.each do |overrides|
          flow = sign_in.call(authority, "microsoft", ->(nonce : String) { microsoft_claims.call(nonce, overrides) }, signing_key)
          refused.call(flow[:response], "invalid_token", authority.domain)
        end
      end
    end

    describe "state and tickets" do
      it "serves the callback on the platform host only" do
        authority = tenant.call(google_only)
        started = kickoff.call(authority, "google", nil)
        client.get("/auth/platform/callback?code=c&state=#{started[:params]["state"]}", headers: HTTP::Headers{"Host" => "localhost"}).status_code.should eq 404
        sso.sso_host = nil
        callback.call("code=c&state=#{started[:params]["state"]}").status_code.should eq 404
      end

      it "refuses an unknown, expired or reused state" do
        authority = tenant.call(google_only)
        refused.call(callback.call("code=c&state=unknown"), "invalid_state", nil)
        refused.call(callback.call("code=c"), "invalid_state", nil)

        expired = kickoff.call(authority, "google", nil)
        sso.redis(&.del(Utils::PlatformSSO::STATE_PREFIX + expired[:params]["state"]))
        refused.call(callback.call("code=c&state=#{expired[:params]["state"]}"), "invalid_state", nil)

        flow = sign_in.call(authority, "google", ->(nonce : String) { google_claims.call(nonce, PlatformSSOSpec::Claims.new) }, signing_key)
        ticket_of.call(flow[:response])
        refused.call(callback.call("code=the-code&state=#{flow[:started][:params]["state"]}"), "invalid_state", nil)
      end

      it "refuses a state whose domain has since disabled the provider" do
        authority = tenant.call(google_only)
        started = kickoff.call(authority, "google", nil)
        authority.internals = {} of String => JSON::Any
        authority.save!
        refused.call(callback.call("code=c&state=#{started[:params]["state"]}"), "provider_not_enabled", authority.domain)
      end

      it "refuses an unknown, expired or reused ticket" do
        authority = tenant.call(google_only)
        flow = sign_in.call(authority, "google", ->(nonce : String) { google_claims.call(nonce, PlatformSSOSpec::Claims.new) }, signing_key)
        ticket = ticket_of.call(flow[:response])
        cookie = flow[:started][:cookie]

        complete.call(authority, ticket, cookie).status_code.should eq 303
        refused.call(complete.call(authority, ticket, cookie), "invalid_ticket", nil)
        refused.call(complete.call(authority, "unknown", cookie), "invalid_ticket", nil)

        flow = sign_in.call(authority, "google", ->(nonce : String) { google_claims.call(nonce, PlatformSSOSpec::Claims.new) }, signing_key)
        ticket = ticket_of.call(flow[:response])
        sso.redis(&.del(Utils::PlatformSSO::TICKET_PREFIX + ticket))
        refused.call(complete.call(authority, ticket, flow[:started][:cookie]), "invalid_ticket", nil)
      end

      it "refuses a ticket at another domain and spends it" do
        authority = tenant.call(google_only)
        other = tenant.call(google_only)
        flow = sign_in.call(authority, "google", ->(nonce : String) { google_claims.call(nonce, PlatformSSOSpec::Claims.new) }, signing_key)
        ticket = ticket_of.call(flow[:response])

        refused.call(complete.call(other, ticket, flow[:started][:cookie]), "invalid_ticket", nil)
        refused.call(complete.call(authority, ticket, flow[:started][:cookie]), "invalid_ticket", nil)
      end

      it "refuses a ticket in a browser that did not start the sign in" do
        authority = tenant.call(google_only)
        flow = sign_in.call(authority, "google", ->(nonce : String) { google_claims.call(nonce, PlatformSSOSpec::Claims.new) }, signing_key)
        ticket = ticket_of.call(flow[:response])

        refused.call(complete.call(authority, ticket, nil), "invalid_ticket", nil)
        ::PlaceOS::Model::User.where(authority_id: authority.id.as(String)).count.should eq 0
      end
    end
  end
end
