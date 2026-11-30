require "log/spec"
require "./helper"

module PlaceOS::Auth
  private module RequestLoggingSpec
    KEYS = "/auth/oauth/discovery/keys"

    def self.call(request : HTTP::Request)
      handler = RequestLogHandler.new(LOG_FILTERS, ms: true)
      handler.next = ActionController::SpecHelper.new.route_handler
      response = HTTP::Server::Response.new(IO::Memory.new)
      context = HTTP::Server::Context.new(request, response)

      logs = ::Log.capture("action-controller", :info) { handler.call(context) }
      entry = logs.check("request response log") { |log| log.data[:event]?.try(&.raw) == "response" }.entry
      entry.data[:status].raw.should eq response.status_code
      {response, entry.context}
    end

    def self.session_cookie(user_id : String, expires : Time) : String
      session = ActionController::Session.new
      session[Utils::SessionHelper::SESSION_UID_KEY] = user_id
      session[Utils::SessionHelper::SESSION_EXP_KEY] = expires.to_unix
      cookies = HTTP::Cookies.new
      session.encode(cookies)
      "#{SESSION_COOKIE_NAME}=#{cookies[SESSION_COOKIE_NAME].value}"
    end
  end

  describe RequestLogHandler do
    around_each do |example|
      # The shared spec client bypasses the middleware that scopes the log context.
      ::Log.with_context do
        ::Log.context.clear
        example.run
      end
    end

    it "logs the domain even when no authority or route matches" do
      headers = HTTP::Headers{"Host" => "unknown.example:8443"}
      {RequestLoggingSpec::KEYS, "/missing"}.each do |path|
        _, fields = RequestLoggingSpec.call(HTTP::Request.new("GET", path, headers))
        fields[:domain].raw.should eq "unknown.example"
        fields[:authority_id]?.should be_nil
        fields[:user_id]?.should be_nil
      end
    end

    it "omits a malformed host and keeps the response log" do
      headers = HTTP::Headers{"Host" => "unknown.example user_id=fake"}
      response, fields = RequestLoggingSpec.call(HTTP::Request.new("GET", RequestLoggingSpec::KEYS, headers))
      response.status_code.should eq 200
      fields[:domain]?.should be_nil
      fields[:authority_id]?.should be_nil
      fields[:user_id]?.should be_nil
    end

    it "logs a successful sign-in from the login worker and attributes the following session request" do
      authority = Model::Authority.find_by_domain("localhost").not_nil!
      user = Model::Generator.user(authority)
      password = "request-log-spec-password"
      user.password = password
      user.save!

      headers = HTTP::Headers{"Host" => "localhost:443", "Content-Type" => "application/json", "X-Request-ID" => "signin-test"}
      body = {email: user.email.to_s, password: password}.to_json
      response, fields = RequestLoggingSpec.call(HTTP::Request.new("POST", "/auth/signin", headers, body))
      response.status_code.should eq 202
      fields[:request_id].raw.should eq "signin-test"
      fields[:domain].raw.should eq "localhost"
      fields[:authority_id].raw.should eq authority.id
      fields[:user_id].raw.should eq user.id

      headers["Cookie"] = "#{SESSION_COOKIE_NAME}=#{response.cookies[SESSION_COOKIE_NAME].value}"
      _, fields = RequestLoggingSpec.call(HTTP::Request.new("GET", RequestLoggingSpec::KEYS, headers))
      fields[:authority_id].raw.should eq authority.id
      fields[:user_id].raw.should eq user.id

      headers["Cookie"] = RequestLoggingSpec.session_cookie(user.id.as(String), 1.minute.ago)
      response, fields = RequestLoggingSpec.call(HTTP::Request.new("GET", RequestLoggingSpec::KEYS, headers))
      fields[:authority_id].raw.should eq authority.id
      fields[:user_id]?.should be_nil
      response.cookies[SESSION_COOKIE_NAME]?.should be_nil
    ensure
      user.try &.destroy
    end

    it "logs the bearer user once the action validates the token" do
      user, headers = Spec::Authentication.authenticated
      _, fields = RequestLoggingSpec.call(HTTP::Request.new("GET", "/auth/authority", headers))
      fields[:authority_id].raw.should eq user.authority_id
      fields[:user_id].raw.should eq user.id

      headers["Authorization"] = "Bearer invalid"
      _, fields = RequestLoggingSpec.call(HTTP::Request.new("GET", "/auth/authority", headers))
      fields[:user_id]?.should be_nil
    end

    it "logs the selected strategy on a domain with multiple authentication sources" do
      authority = Model::Authority.find_by_domain("localhost").not_nil!
      oauth_strats = Array.new(2) { Model::Generator.oauth_strat(authority) }
      oauth_strats.each(&.save!)
      saml_strat = Model::Generator.adfs_strat(authority)
      saml_strat.issuer = "https://sp.example.test/metadata"
      saml_strat.save!

      headers = HTTP::Headers{"Host" => "localhost"}
      {
        {"oauth2", oauth_strats[0].id},
        {"oauth2", oauth_strats[1].id},
        {"adfs", saml_strat.id},
        {"saml", saml_strat.id},
      }.each do |provider, id|
        response, fields = RequestLoggingSpec.call(HTTP::Request.new("GET", "/auth/#{provider}?id=#{id}", headers))
        response.status_code.should eq 303
        fields[:authority_id].raw.should eq authority.id
        fields[:auth_id].raw.should eq id
      end

      response, fields = RequestLoggingSpec.call(HTTP::Request.new("GET", "/auth/adfs/callback?id=#{saml_strat.id}", headers))
      response.headers["Location"].should eq "/auth/failure"
      fields[:auth_id].raw.should eq saml_strat.id

      response, fields = RequestLoggingSpec.call(HTTP::Request.new("GET", "/auth/oauth2?id=missing", headers))
      response.status_code.should eq 404
      fields[:authority_id].raw.should eq authority.id
      fields[:auth_id]?.should be_nil
    ensure
      oauth_strats.try &.each(&.destroy)
      saml_strat.try &.destroy
    end

    it "preserves available fields and still serves a request when either lookup raises" do
      user = Spec::Authentication.user
      headers = HTTP::Headers{
        "Host"   => "localhost",
        "Cookie" => RequestLoggingSpec.session_cookie(user.id.as(String), 1.minute.from_now),
      }
      {"authority", "user"}.each do |table|
        PgORM::Database.transaction do |tx|
          tx.connection.exec(%(ALTER TABLE "#{table}" RENAME TO "request_log_unavailable"))
          response, fields = RequestLoggingSpec.call(HTTP::Request.new("GET", RequestLoggingSpec::KEYS, headers))
          response.status_code.should eq 200
          fields[:domain].raw.should eq "localhost"
          fields[:request_id]?.should_not be_nil
          fields[:authority_id]?.try(&.raw).should eq(table == "user" ? user.authority_id : nil)
          fields[:user_id]?.should be_nil
          raise DB::Rollback.new
        end
      end
    end

    it "logs both health probes without resolving the authority" do
      headers = HTTP::Headers{"Host" => "localhost"}
      {"/auth/healthz", "/auth/authority?health=1"}.each do |path|
        response, fields = RequestLoggingSpec.call(HTTP::Request.new("GET", path, headers))
        response.status_code.should eq 200
        fields[:domain].raw.should eq "localhost"
        fields[:authority_id]?.should be_nil
      end
    end
  end
end
