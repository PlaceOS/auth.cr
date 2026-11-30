require "action-controller/log_handler"

class HTTP::Server::Context
  getter auth_log_domain : String? do
    domain = request.hostname
    # Host is client supplied and the line formatter writes fields as plain text.
    domain if domain && domain.bytesize <= 253 && domain.ascii_only? && domain.matches?(/\A[a-zA-Z0-9._:-]+\z/)
  end
end

module PlaceOS::Auth
  class RequestLogHandler < ActionController::LogHandler
    def call_next(context : HTTP::Server::Context) : Nil
      if domain = context.auth_log_domain
        ::Log.context.set(domain: domain)
      end
      super
    end
  end
end
