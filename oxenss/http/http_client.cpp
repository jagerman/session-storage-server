#include "http_client.h"

#include <oxenss/version.h>

#include <event2/event.h>
#include <curl/curl.h>
#include <oxen/log.hpp>

#include <chrono>
#include <new>
#include <stdexcept>
#include <utility>

namespace oxenss::http {

namespace log = oxen::log;

auto logcat = log::Cat("http");

const std::string user_agent = fmt::format("Oxen Storage Server/{}", STORAGE_SERVER_VERSION_STRING);

Request::Request(const std::string& url) : curl_{curl_easy_init()} {
    if (!curl_)
        throw std::runtime_error{"Failed to create a libcurl handle"};
    auto* curl = curl_.get();
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, error_buffer_.data());
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, &Request::on_header);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, this);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, &Request::on_body);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, this);
    // Without this libcurl times out DNS lookups with SIGALRM, which cannot be used safely in a
    // multithreaded program.
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
}

void Request::add_header(const std::string& line) {
    auto* list = curl_slist_append(headers_.get(), line.c_str());
    if (!list)
        throw std::bad_alloc{};
    // curl_slist_append returns the existing head when appending to a non-empty list, so the old
    // pointer must be released rather than freed when replacing it.
    headers_.release();
    headers_.reset(list);
    curl_easy_setopt(curl_.get(), CURLOPT_HTTPHEADER, list);
}

void Request::post(std::string body) {
    body_ = std::move(body);
    curl_easy_setopt(curl_.get(), CURLOPT_POSTFIELDS, body_.data());
    curl_easy_setopt(
            curl_.get(), CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body_.size()));
}

size_t Request::on_header(char* data, size_t size, size_t nitems, void* self) {
    auto& response = static_cast<Request*>(self)->response_;
    size_t len = size * nitems;
    std::string_view line{data, len};
    util::trim(line);
    if (line.starts_with("HTTP/")) {
        // Each status line starts a new response (after a 100 Continue, for instance), whose
        // headers replace those of the one before.
        response.status_line = line;
        response.reason.clear();
        response.headers.clear();
        // The reason phrase is whatever follows the protocol and status code fields.
        if (auto code = line.find_first_of(" \t"); code != std::string_view::npos)
            if (auto reason = line.find_first_of(" \t", code + 1); reason != std::string_view::npos)
                response.reason = line.substr(reason + 1);
    } else if (auto colon = line.find(':'); colon != std::string_view::npos) {
        auto value = line.substr(colon + 1);
        util::trim(value);
        response.headers.insert_or_assign(std::string{line.substr(0, colon)}, std::string{value});
    }
    return len;
}

size_t Request::on_body(char* data, size_t size, size_t nmemb, void* self) {
    size_t len = size * nmemb;
    static_cast<Request*>(self)->response_.body.append(data, len);
    return len;
}

Response Request::finish(CURLcode result) {
    response_.error = result;
    response_.error_message = error_buffer_.data();
    long code = 0;
    curl_easy_getinfo(curl_.get(), CURLINFO_RESPONSE_CODE, &code);
    response_.status_code = static_cast<int>(code);
    char* url = nullptr;
    curl_easy_getinfo(curl_.get(), CURLINFO_EFFECTIVE_URL, &url);
    if (url)
        response_.url = url;
    return std::exchange(response_, {});
}

struct curl_context {
    Client& client;
    curl_socket_t sockfd;
    event* evt;

    curl_context(Client& client, curl_socket_t fd) :
            client{client},
            sockfd{fd},
            evt{event_new(client.loop.get_event_base(), sockfd, 0, Client::curl_perform_c, this)} {}
    ~curl_context() {
        event_del(evt);
        event_free(evt);
    }
};

void Client::curl_perform_c(int /*fd*/, short event, void* cctx) {
    int running_handles;
    int flags = 0;
    auto* ctx = static_cast<curl_context*>(cctx);
    auto& client = ctx->client;

    if (event & EV_READ)
        flags |= CURL_CSELECT_IN;
    if (event & EV_WRITE)
        flags |= CURL_CSELECT_OUT;

    curl_multi_socket_action(client.curl_multi.get(), ctx->sockfd, flags, &running_handles);
    // Can't use `ctx` anymore because it might have been destroyed during the above call (typically
    // because the socket is no longer being polled).

    client.check_multi_info();
}

void Client::on_timeout() {
    int running_handles;
    curl_multi_socket_action(curl_multi.get(), CURL_SOCKET_TIMEOUT, 0, &running_handles);
    check_multi_info();
}

int Client::start_timeout_c(CURLM* /*multi*/, long timeout_ms, void* userp) {
    auto& client = *static_cast<Client*>(userp);
    evtimer_del(client.ev_timeout);
    if (timeout_ms >= 0) {
        timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        if (timeout_ms == 0)
            tv.tv_usec = 1; /* 0 means call socket_action asap */
        evtimer_add(client.ev_timeout, &tv);
    }
    return 0;
}

int Client::handle_socket_c(
        CURL* /*easy*/, curl_socket_t s, int action, void* userp, void* socketp) {
    auto& client = *static_cast<Client*>(userp);
    auto* curl_ctx = static_cast<curl_context*>(socketp);
    int events = 0;

    switch (action) {
        case CURL_POLL_IN:
        case CURL_POLL_OUT:
        case CURL_POLL_INOUT:
            if (!curl_ctx) {
                curl_ctx = new curl_context{client, s};
                curl_multi_assign(client.curl_multi.get(), s, curl_ctx);
            }

            if (action != CURL_POLL_IN)
                events |= EV_WRITE;
            if (action != CURL_POLL_OUT)
                events |= EV_READ;

            events |= EV_PERSIST;

            event_del(curl_ctx->evt);
            event_assign(
                    curl_ctx->evt,
                    client.loop.get_event_base(),
                    curl_ctx->sockfd,
                    events,
                    Client::curl_perform_c,
                    curl_ctx);
            event_add(curl_ctx->evt, NULL);

            break;
        case CURL_POLL_REMOVE:
            if (curl_ctx) {
                curl_multi_assign(client.curl_multi.get(), s, nullptr);
                delete curl_ctx;
            }
            break;
        default: log::error(logcat, "Unexpected socket action {} from libcurl", action);
    }

    return 0;
}

void Client::check_multi_info() {
    int pending;
    while (CURLMsg* message = curl_multi_info_read(curl_multi.get(), &pending)) {
        if (message->msg == CURLMSG_DONE) {
            auto it = active_reqs.find(message->easy_handle);
            assert(it != active_reqs.end());
            auto& [request, callback] = it->second;
            auto resp = request->finish(message->data.result);
            if (callback) {
                try {
                    callback(std::move(resp));
                } catch (const std::exception& e) {
                    log::error(logcat, "HTTP response handler raised exception: {}", e.what());
                }
            }
            curl_multi_remove_handle(curl_multi.get(), message->easy_handle);
            active_reqs.erase(it);
        } else {
            log::warning(
                    logcat,
                    "Unexpected/unhandled curl-multi message type: {}",
                    static_cast<int>(message->msg));
        }
    }
}

Client::Client(oxen::quic::Loop& loop_) :
        loop{loop_},
        ev_timeout{evtimer_new(
                loop.get_event_base(),
                [](evutil_socket_t /*fd*/, short /*events*/, void* arg) {
                    static_cast<Client*>(arg)->on_timeout();
                },
                this)} {
    // curl_easy_init() initializes libcurl globally on first use, which libcurl before 7.84 cannot
    // do safely while other threads are using it.  Initializing here, before any request exists,
    // lets post() be called from any thread.
    if (auto rc = curl_global_init(CURL_GLOBAL_DEFAULT); rc != CURLE_OK)
        throw std::runtime_error{
                fmt::format("Failed to initialize libcurl: {}", curl_easy_strerror(rc))};
    curl_multi.reset(curl_multi_init());
    if (!curl_multi)
        throw std::runtime_error{"Failed to create a libcurl multi handle"};
    auto* multi = curl_multi.get();
    curl_multi_setopt(multi, CURLMOPT_SOCKETDATA, this);
    curl_multi_setopt(multi, CURLMOPT_SOCKETFUNCTION, Client::handle_socket_c);
    curl_multi_setopt(multi, CURLMOPT_TIMERDATA, this);
    curl_multi_setopt(multi, CURLMOPT_TIMERFUNCTION, Client::start_timeout_c);
}

Client::~Client() {
    loop.call_get([this] {
        alive.reset();
        for (auto& [easy, req] : active_reqs)
            curl_multi_remove_handle(curl_multi.get(), easy);
        active_reqs.clear();
        curl_multi.reset();
        event_free(ev_timeout);
    });
    curl_global_cleanup();
}

void Client::post(
        response_callback cb,
        std::string url,
        std::string payload,
        std::chrono::milliseconds timeout,
        std::optional<std::string> host_override,
        bool https_disable_validation) {
    // The request is shared only because the loop's job queue requires copyable jobs.
    auto req = std::make_shared<Request>(url);
    auto* curl = req->handle();
    curl_easy_setopt(curl, CURLOPT_USERAGENT, user_agent.c_str());
    req->add_header("Content-Type: application/octet-stream");
    if (host_override)
        req->add_header("Host: " + *host_override);
    // libcurl would otherwise send "Expect: 100-continue" for large bodies and then hold the body
    // back until the server answers it or a second passes.
    req->add_header("Expect:");
    // An empty string asks for every compression method libcurl supports; responses are
    // decompressed before they reach the callback.
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, static_cast<long>(timeout.count()));
    curl_easy_setopt(curl, CURLOPT_TCP_KEEPALIVE, 1L);
    // Following redirects with a limit of zero makes a redirect response fail the request with
    // CURLE_TOO_MANY_REDIRECTS, rather than passing the 3xx response back to the caller.
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 0L);
    curl_easy_setopt(curl, CURLOPT_SSLVERSION, static_cast<long>(CURL_SSLVERSION_TLSv1_2));
#ifdef CURLSSLOPT_NATIVE_CA
    // This verifies certificates against the operating system's CA store, where the TLS backend
    // supports doing so.
    curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, static_cast<long>(CURLSSLOPT_NATIVE_CA));
#endif
    if (https_disable_validation) {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    }
    req->post(std::move(payload));
    loop.call([this,
               alive = std::weak_ptr{alive},
               req = std::move(req),
               cb = std::move(cb)]() mutable {
        if (alive.expired())
            return;  // this got destroyed before we got into the call
        auto* easy = req->handle();
        curl_multi_add_handle(curl_multi.get(), easy);
        active_reqs.emplace(easy, active_request{std::move(req), std::move(cb)});
    });
}

}  // namespace oxenss::http
