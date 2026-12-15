require "html"
require "multi_auth"
require "oauth2"
require "placeos-models"

module PlaceOS::Auth
  # Platform Google / Microsoft sign in, see `Utils::PlatformSSO`.
  #
  #   * GET `/auth/platform`             — tenant: the single enabled provider, or a chooser
  #   * GET `/auth/platform/:provider`   — tenant: store state, redirect to the IdP
  #   * GET `/auth/platform/callback`    — `PLATFORM_SSO_HOST` only: verify, relay a ticket
  #   * GET `/auth/platform/complete`    — tenant: redeem the ticket, sign in
  #
  # The static `platform` segment takes precedence over `/auth/:provider`.
  # Refusals land on `/auth/failure?error=<reason>`, as provider failures do.
  class PlatformCallbacks < Application
    base "/auth"

    alias SSO = Utils::PlatformSSO

    SESSION_BINDING = "platform_sso"

    # ---- GET /auth/platform --------------------------------------------

    @[AC::Route::GET("/platform")]
    def index(continue : String? = nil) : Nil
      authority = current_authority || raise Error::NotFound.new("authority not found")
      enabled = SSO.enabled_providers(authority)
      query = continue ? "?#{URI::Params.encode({"continue" => continue})}" : ""

      case enabled.size
      when 0 then refuse "platform_sso_not_enabled"
      when 1 then redirect_to "/auth/platform/#{enabled.first.id}#{query}", :see_other
      else
        links = enabled.join do |provider|
          href = HTML.escape("/auth/platform/#{provider.id}#{query}")
          %(<li><a href="#{href}">Sign in with #{provider.id == "google" ? "Google" : "Microsoft"}</a></li>)
        end
        render html: <<-HTML
          <!doctype html>
          <html lang="en">
          <head><meta charset="utf-8"><title>Sign in</title></head>
          <body><h1>Sign in</h1><ul>#{links}</ul></body></html>
          HTML
      end
    end

    # ---- GET /auth/platform/callback -----------------------------------

    @[AC::Route::GET("/platform/callback")]
    def callback(code : String? = nil, state : String? = nil, error : String? = nil) : Nil
      raise Error::NotFound.new("not found") unless SSO.sso_host?(request.hostname)

      stored = state.presence.try { |key| SSO.take_state(key) }
      return refuse("invalid_state") unless stored

      authority = ::PlaceOS::Model::Authority.find?(stored.authority_id)
      return refuse("invalid_state") unless authority
      host = authority_host(authority)

      provider = SSO.providers[stored.provider]?
      return refuse("provider_not_enabled", host) unless provider && SSO.enabled?(authority, provider)
      return refuse("access_denied", host) if error || code.nil? || code.empty?

      identity = begin
        SSO.verify(provider, provider.exchange(code, SSO.redirect_uri), stored.nonce)
      rescue ex : SSO::Error | IO::Error | OpenSSL::Error | JSON::ParseException
        Log.warn(exception: ex) { {action: "platform_sso.callback", message: "sign in could not be verified", provider: provider.id} }
        return refuse("invalid_token", host)
      end

      restriction = identity.restriction.try(&.downcase)
      unless restriction && SSO.allowed(authority, provider).includes?(restriction)
        Log.warn { {action: "platform_sso.callback", message: "account is not permitted on this domain", provider: provider.id, restriction: restriction} }
        return refuse("account_not_permitted", host)
      end

      ticket = SSO.random_token
      SSO.store_ticket(ticket, SSO::Ticket.new(
        authority_id: stored.authority_id,
        provider: provider.id,
        subject: identity.subject,
        email: identity.email,
        name: identity.name,
        continue: stored.continue,
        binding: stored.binding,
      ))

      params = URI::Params.encode({"ticket" => ticket})
      redirect_to "https://#{host}/auth/platform/complete?#{params}", :see_other
    end

    # ---- GET /auth/platform/complete -----------------------------------

    @[AC::Route::GET("/platform/complete")]
    def complete(ticket : String? = nil) : Nil
      authority = current_authority || raise Error::NotFound.new("authority not found")

      binding = session.delete(SESSION_BINDING)
      redeemed = ticket.presence.try { |key| SSO.take_ticket(key) }
      unless redeemed && redeemed.authority_id == authority.id && redeemed.binding == binding
        Log.warn { {action: "platform_sso.complete", message: "ticket unknown, spent, for another domain or another browser"} }
        return refuse("invalid_ticket")
      end

      provider = "platform_#{redeemed.provider}"
      oauth_user = ::MultiAuth::User.new(
        provider,
        redeemed.subject,
        redeemed.name.presence,
        {sub: redeemed.subject, email: redeemed.email, name: redeemed.name}.to_json,
        # the IdP tokens are not kept, an empty bearer leaves the user's alone
        ::OAuth2::AccessToken::Bearer.new("", nil),
      )
      oauth_user.email = redeemed.email

      result = Utils::OAuthUserMapper.map(
        authority: authority,
        oauth_user: oauth_user,
        current_session_user: session_user,
      )

      remove_session
      new_session(result.user)
      LoginEvents.record_login(result.user, provider)

      target = sanitize_continue(redeemed.continue) || "/"
      redirect_to target.gsub(' ', "%20"), :see_other
    end

    # ---- GET /auth/platform/:provider ----------------------------------

    @[AC::Route::GET("/platform/:provider")]
    def initiate(provider : String, continue : String? = nil) : Nil
      authority = current_authority || raise Error::NotFound.new("authority not found")
      platform = SSO.providers[provider]?
      return refuse("provider_not_enabled") unless platform && SSO.enabled?(authority, platform)

      target = continue.try { |path| sanitize_continue(path) } || consume_continue || "/"
      state = SSO.random_token
      nonce = SSO.random_token
      binding = SSO.random_token
      SSO.store_state(state, SSO::State.new(
        authority_id: authority.id.as(String),
        provider: platform.id,
        nonce: nonce,
        continue: target,
        binding: binding,
      ))
      session[SESSION_BINDING] = binding

      redirect_to platform.authorize_url(SSO.redirect_uri, state, nonce), :see_other
    end

    # ---- helpers -------------------------------------------------------

    private def authority_host(authority : ::PlaceOS::Model::Authority) : String
      domain = authority.domain
      URI.parse(domain).host.presence || domain
    end

    # Sends the browser to the failure page, on the tenant's host when known.
    private def refuse(reason : String, host : String? = nil) : Nil
      Log.warn { {action: "platform_sso", message: "sign in refused", reason: reason} }
      origin = host ? "https://#{host}" : ""
      redirect_to "#{origin}/auth/failure?error=#{reason}", :found
    end
  end
end
