#pragma once

#include <array>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

#include <curl/curl.h>
#include <oxen/quic/network.hpp>
#include <oxenss/utils/string_utils.hpp>

struct event;

namespace oxenss::http {

struct curl_easy_deleter {
    void operator()(CURL* curl) const { curl_easy_cleanup(curl); }
};
struct curl_multi_deleter {
    void operator()(CURLM* multi) const { curl_multi_cleanup(multi); }
};
struct curl_slist_deleter {
    void operator()(curl_slist* list) const { curl_slist_free_all(list); }
};

/// Owning pointers to libcurl objects, which free them with the matching libcurl call.
using curl_easy_ptr = std::unique_ptr<CURL, curl_easy_deleter>;
using curl_multi_ptr = std::unique_ptr<CURLM, curl_multi_deleter>;
using curl_slist_ptr = std::unique_ptr<curl_slist, curl_slist_deleter>;

/// Orders HTTP header names case-insensitively, so that a header can be looked up however the
/// server capitalized its name.
struct header_name_less {
    using is_transparent = void;
    bool operator()(std::string_view a, std::string_view b) const {
        return util::string_iless(a, b);
    }
};

/// The outcome of an HTTP request made through a Request.
struct Response {
    /// The libcurl result of the request: CURLE_OK if a response arrived, whatever its status
    /// code, or otherwise the reason that none did (such as CURLE_OPERATION_TIMEDOUT).
    CURLcode error = CURLE_OK;
    /// libcurl's description of the error, if there was one.
    std::string error_message;
    /// The HTTP status code of the response, or 0 if no response arrived.
    int status_code = 0;
    /// The status line of the response without its line ending, such as "HTTP/1.1 200 OK".
    /// HTTP/2 has no reason phrase, so an HTTP/2 status line is just "HTTP/2 200".
    std::string status_line;
    /// The reason phrase from the status line ("OK"), or empty if it had none.
    std::string reason;
    /// The header fields of the response.  When a field appears more than once, the last value
    /// received is kept.
    std::map<std::string, std::string, header_name_less> headers;
    /// The body of the response.
    std::string body;
    /// The URL that the request was last made to.
    std::string url;
};

/// A single HTTP request on its own libcurl easy handle, along with everything libcurl refers to
/// while performing it: the header list, the request body, the error buffer and the response
/// being collected.  Since libcurl holds pointers into this object, it can be neither copied nor
/// moved.
///
/// The handle can be configured further through handle(), and is performed by the caller (with
/// curl_easy_perform() or through a multi handle), after which finish() returns the response.  A
/// request can be performed more than once; its handle keeps its connection open in between, so
/// a repeated request reuses the connection.
class Request {
  public:
    /// Creates a GET request for `url` that collects the response into this object.  Throws if
    /// libcurl cannot create a handle.
    explicit Request(const std::string& url);

    Request(const Request&) = delete;
    Request(Request&&) = delete;
    Request& operator=(const Request&) = delete;
    Request& operator=(Request&&) = delete;

    /// Returns the libcurl easy handle of the request.
    CURL* handle() const { return curl_.get(); }

    /// Adds a header line, such as "Content-Type: text/plain", to the request.  A line with a name
    /// and colon but no value, such as "Expect:", stops libcurl from sending a header it would
    /// otherwise add itself.
    void add_header(const std::string& line);

    /// Makes the request a POST with `body` as its body.
    void post(std::string body);

    /// Returns the response once libcurl has finished performing the request, with `result` the
    /// libcurl result of the transfer, and readies the request to be performed again.
    Response finish(CURLcode result);

  private:
    curl_easy_ptr curl_;
    curl_slist_ptr headers_;
    std::string body_;
    std::array<char, CURL_ERROR_SIZE> error_buffer_{};
    Response response_;

    static size_t on_header(char* data, size_t size, size_t nitems, void* self);
    static size_t on_body(char* data, size_t size, size_t nmemb, void* self);
};

/// Async client for making outbound storage server HTTP post requests.
class Client {
  public:
    using response_callback = std::function<void(Response r)>;

    // Starts a new client, attaching itself to the event loop and ready for requests.
    explicit Client(oxen::quic::Loop& loop);

    // Non-copyable, non-movable
    Client(const Client&) = delete;
    Client(Client&&) = delete;
    Client& operator=(const Client&) = delete;
    Client& operator=(Client&&) = delete;

    // Kills all current requests and shuts down.  Callbacks on pending requests are *not* invoked.
    ~Client();

    // Initiates a new POST request.  When the request complete (or times out) `cb` will be invoked
    // with the Response.  Note that cb is invoked inside the event loop context, so it should try
    // to be fast and definitely not do anything blocking.
    void post(
            response_callback cb,
            std::string url,
            std::string payload,
            std::chrono::milliseconds timeout,
            std::optional<std::string> host_override = std::nullopt,
            bool https_disable_validation = false);

  private:
    struct active_request {
        std::shared_ptr<Request> request;
        response_callback callback;
    };

    oxen::quic::Loop& loop;
    event* ev_timeout;
    std::shared_ptr<const bool> alive = std::make_shared<bool>(true);
    curl_multi_ptr curl_multi;
    std::unordered_map<CURL*, active_request> active_reqs;

    friend struct curl_context;

    static void curl_perform_c(int fd, short event, void* cctx);
    void on_timeout();
    static int start_timeout_c(CURLM* multi, long timeout_ms, void* userp);
    static int handle_socket_c(CURL* easy, curl_socket_t s, int action, void* self, void* socketp);

    void check_multi_info();
};

}  // namespace oxenss::http
