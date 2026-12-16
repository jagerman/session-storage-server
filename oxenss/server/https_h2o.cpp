#include "https_h2o.h"

#include <oxenss/logging/oxen_logger.h>
#include <oxenss/utils/string_utils.hpp>

#include <h2o.h>
#include <h2o/httpclient.h>
#include <h2o/multithread.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <fmt/format.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <future>
#include <mutex>
#include <new>
#include <optional>
#include <system_error>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <vector>

extern "C" {
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>
}

namespace oxenss::server {

static auto logcat = log::Cat("server");

namespace {

    using namespace std::literals;

    // How long shutdown lets in-flight requests finish before failing whatever is left, and then
    // how long it gives those failures (and connection closes) to reach the wire.
    constexpr auto shutdown_grace = 5s;
    constexpr auto shutdown_flush = 1s;

    // A response body is handed to H2O this much at a time.  H2O asks for each next piece once it
    // has written out the last, which is how progress is measured for RESPONSE_SEND_WINDOW.
    constexpr size_t response_piece_size = 64 * 1024;

    // How many request bodies one HTTP/2 connection may have arriving at once.  H2O's default is
    // 1, which would queue a client's concurrent uploads behind one another.
    constexpr size_t max_streaming_uploads_per_connection = 16;

    // How long an HTTP/2 connection with nothing in flight is kept open.  H2O's default of 10
    // seconds would make a client that keeps one connection for its requests set up a new one
    // whenever its requests are further apart than that.
    constexpr auto http2_idle_timeout = 60s;

    struct h2o_call;
    struct request_state;
    struct conn_state;

    // A timer belonging to a connection.  The H2O timer comes first, so that the timer H2O hands to
    // the callback is also a pointer to this.
    struct conn_timer {
        h2o_timer_t timer;
        conn_state* conn;
    };
    static_assert(std::is_standard_layout_v<conn_timer>);

    // Everything kept for one accepted connection: its minimum transfer rates and their timers, and
    // the requests on it.  It is created when the connection is accepted and dropped from the
    // registry when its socket closes; requests and responses still holding it after that find
    // `sock` cleared and leave it alone.  Loop thread only.
    struct conn_state : std::enable_shared_from_this<conn_state> {
        HTTPS_H2O::Impl& impl;
        // The connection's socket, or nullptr once it has closed (or if the connection could not be
        // matched to its socket, in which case nothing here can close it or time it out).
        h2o_socket_t* sock;
        // This is H2O's connection object, known once a request has arrived on it.
        h2o_conn_t* h2o_conn = nullptr;
        // Where the connection is registered (see Impl::conns_by_addr), so that it can be removed
        // when it closes.
        std::string addr_key;
        std::optional<uint64_t> id;
        // This is the client's address, for logging, known once a request has arrived.
        std::string remote;
        // The minimum rates (see BODY_RECEIVE_WINDOW and RESPONSE_SEND_WINDOW), and the timers that
        // fire when their windows run out, so that a transfer that stops altogether fails just like
        // one that trickles.
        TransferClock upload{BODY_RECEIVE_WINDOW, BODY_RECEIVE_WINDOW_BYTES};
        TransferClock download{RESPONSE_SEND_WINDOW, RESPONSE_SEND_WINDOW_BYTES};
        conn_timer upload_timer{{}, this};
        conn_timer download_timer{{}, this};
        // These are the requests on the connection still waiting for their responses.
        std::unordered_set<request_state*> requests;
        // Set once the connection has been found too slow; from then on nothing more is done for
        // it.
        bool failed = false;
        // Set when the core has already logged the upload that made the connection fail.
        bool failure_logged = false;

        conn_state(HTTPS_H2O::Impl& impl, h2o_socket_t* sock);
        ~conn_state();
        conn_state(const conn_state&) = delete;
        conn_state& operator=(const conn_state&) = delete;
    };

    // The state of one request that needs its body read, shared between the request (which H2O
    // frees when the request completes or the client goes away) and the HttpsCall (which can
    // outlive it, if the client leaves while a worker is still busy).  Everything here except the
    // shared_ptr's own reference count is touched only on the loop thread.
    struct request_state : std::enable_shared_from_this<request_state> {
        HTTPS_H2O::Impl& impl;
        // The H2O request, or nullptr once H2O has freed it.
        h2o_req_t* req;
        // Owns the call while its body is being read; once the body is complete the call is
        // handed to the core and this is empty.
        std::shared_ptr<h2o_call> reading;
        // The call, for marking it aborted if the request goes away first.
        std::weak_ptr<h2o_call> call;
        // Set once a response has been written to `req`.
        bool responded = false;
        // This is the connection the request arrived on.
        std::shared_ptr<conn_state> conn;
        // Set while this request's body counts against its connection's upload rate.
        bool uploading = false;
        // Set when we stopped reading the body part-way, leaving H2O waiting to hear whether we
        // want the rest (see Impl::finish_abandoned_body()).
        bool body_abandoned = false;

        request_state(HTTPS_H2O::Impl& impl, h2o_req_t* req, std::shared_ptr<conn_state> conn) :
                impl{impl}, req{req}, conn{std::move(conn)} {}
    };

    // A response, and what render() made of it, kept in the request's memory pool for as long as
    // the request lives, so that H2O can send the body and headers straight from it rather than
    // from copies.  While the body is being sent it also tracks how much H2O has taken, which
    // counts against the connection's minimum download rate.
    struct held_response {
        rpc::Response response;
        RenderedResponse rendered;
        // This is the connection whose download rate the body counts against, while it is being
        // sent.
        std::shared_ptr<conn_state> conn;
        // How much of the body has been handed to H2O, and how much of that H2O has not yet
        // finished with.
        size_t offset = 0;
        size_t in_flight = 0;
    };

    // H2O's generator for a response body sent in pieces: H2O calls `proceed` when it wants the
    // next piece.  The generator comes first, so that the one H2O hands back is also a pointer to
    // this.
    struct response_generator {
        h2o_generator_t super;
        HTTPS_H2O::Impl* impl;
        held_response* held;
    };
    static_assert(std::is_standard_layout_v<response_generator>);

    struct h2o_call : HttpsCall {
        std::shared_ptr<request_state> state;

        h2o_call(HTTPS& https, std::shared_ptr<request_state> state) :
                HttpsCall{https}, state{std::move(state)} {}

        // Dropped without a reply (OMQ overloaded): make sure the client gets an error rather than
        // a request left waiting forever.
        ~h2o_call() override;

      protected:
        void send(rpc::Response response, bool force_close) override;
    };

    // What travels through H2O's inter-thread queue.  The queue links messages through the
    // h2o_multithread_message_t, which must come first so that a pointer to it is a pointer to the
    // message; the payload is kept behind a pointer so that this stays a standard-layout type.
    struct reply_payload {
        std::shared_ptr<request_state> state;
        rpc::Response response;
        bool force_close;
    };
    struct reply_message {
        h2o_multithread_message_t super;
        reply_payload* payload;
    };
    static_assert(std::is_standard_layout_v<reply_message>);

    // Lives in the request's memory pool, so that H2O tells us (by disposing of it) when the
    // request is gone.
    struct request_hook {
        std::shared_ptr<request_state> state;
    };

    std::system_error sys_error(std::string_view what) {
        return std::system_error{errno, std::generic_category(), std::string{what}};
    }

    std::string openssl_error() {
        std::string err;
        while (auto code = ERR_get_error()) {
            char buf[256];
            ERR_error_string_n(code, buf, sizeof(buf));
            if (!err.empty())
                err += "; ";
            err += buf;
        }
        return err.empty() ? "unknown error"s : err;
    }

    // Opens a listening socket on `addr`:`port`.  An IPv6 socket also takes IPv4 connections
    // when `dual_stack` is set; that is only possible if nothing else is binding the IPv4 side.
    int open_listener(const std::string& addr, uint16_t port, bool dual_stack) {
        sockaddr_storage ss;
        auto len = static_cast<socklen_t>(to_sockaddr(addr, port, ss));
        bool v6 = ss.ss_family == AF_INET6;

        int fd = socket(ss.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd == -1)
            throw sys_error("socket");
        int on = 1, v6only = dual_stack ? 0 : 1;
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0 ||
            (v6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) != 0) ||
            bind(fd, reinterpret_cast<sockaddr*>(&ss), len) != 0 || listen(fd, SOMAXCONN) != 0) {
            auto err = sys_error("bind");
            close(fd);
            throw err;
        }
        return fd;
    }

    uint16_t local_port(int fd) {
        sockaddr_storage ss{};
        socklen_t len = sizeof(ss);
        if (getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &len) != 0)
            return 0;
        if (ss.ss_family == AF_INET6)
            return ntohs(reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port);
        return ntohs(reinterpret_cast<sockaddr_in*>(&ss)->sin_port);
    }

}  // namespace

struct HTTPS_H2O::Impl {
    HTTPS_H2O& https;
    BindAddresses bind;
    SSL_CTX* ssl_ctx = nullptr;

    h2o_globalconf_t globalconf;

    // H2O's handler, with a way back to us.  H2O allocates it (at the size we ask for) and hands
    // us back the h2o_handler_t, so the handler must come first.
    struct handler {
        h2o_handler_t super;
        Impl* impl;
    };
    static_assert(std::is_standard_layout_v<handler>);

    // Listening sockets, opened by start() and handed to the loop thread.
    std::vector<int> listen_fds;

    // Owned by the loop thread once it is running.
    h2o_evloop_t* loop = nullptr;
    h2o_context_t ctx;
    h2o_accept_ctx_t accept_ctx{};
    std::vector<h2o_socket_t*> listeners;
    // Accepted connections not yet closed, including any still in their TLS handshake.  Shutdown
    // waits for this to reach zero: the loop can only be freed once nothing holds a timer on it.
    size_t open_sockets = 0;
    // Every request still waiting for its response, so that shutdown can fail them.
    std::unordered_map<request_state*, std::weak_ptr<request_state>> live;
    // The state of each open connection.  H2O tells a request nothing about its socket, only the
    // two addresses at either end, so connections are registered by those when accepted, and
    // also by H2O's connection id once a request has arrived to look them up with.  Entries go when
    // the socket closes.
    std::unordered_map<std::string, std::shared_ptr<conn_state>> conns_by_addr;
    std::unordered_map<uint64_t, std::shared_ptr<conn_state>> conns_by_id;

    // Our receiver on the context's inter-thread queue.  `receiving` is cleared (under the mutex)
    // once the loop thread stops taking messages; anything posted after that is dropped, since
    // the request it answers no longer has a connection.
    struct receiver {
        h2o_multithread_receiver_t super;
        Impl* impl;
    };
    static_assert(std::is_standard_layout_v<receiver>);
    receiver replies{{}, this};
    std::mutex replies_mutex;
    bool receiving = false;
    // Replies posted but not yet delivered; the receiver can't be unregistered while any are
    // queued on it.
    std::atomic<size_t> queued_replies{0};

    std::atomic<bool> stop_requested{false};
    std::thread thread;
    bool started = false, stopped = false;

    Impl(HTTPS_H2O& https,
         BindAddresses bind_,
         const std::filesystem::path& ssl_cert,
         const std::filesystem::path& ssl_key) :
            https{https}, bind{std::move(bind_)} {
        setup_tls(ssl_cert, ssl_key);

        h2o_config_init(&globalconf);
        // H2O sends this as the Server header itself, so render()'s copy is skipped in write().
        globalconf.server_name =
                h2o_iovec_init(https.server_header().data(), https.server_header().size());
        // The body size limit is enforced by the core, on Content-Length and on what actually
        // arrives (HttpsCall::append_body()), exactly as for the other backends, so that an
        // over-size request gets the same response whichever backend is running.  H2O never reads
        // more of a body than we ask it for, so its own limit is not needed to bound memory.
        globalconf.max_request_entity_size = SIZE_MAX;
        // This is the longest H2O lets an HTTP/1.1 connection go without progress, reading a
        // request body or writing a response.  Our own minimum rates cover both directions, so this
        // is only a backstop, and has to be longer than RESPONSE_SEND_WINDOW: when H2O gives up on
        // a connection it closes it normally, which leaves the kernel still delivering whatever is
        // queued for it, while our own timer resets it.  (The headers keep H2O's separate 10-second
        // limit.)
        globalconf.http1.req_io_timeout =
                std::chrono::duration_cast<std::chrono::milliseconds>(RESPONSE_SEND_WINDOW + 10s)
                        .count();
        globalconf.http2.idle_timeout =
                std::chrono::duration_cast<std::chrono::milliseconds>(http2_idle_timeout).count();
        globalconf.http2.max_concurrent_streaming_requests_per_connection =
                max_streaming_uploads_per_connection;
        // At shutdown an HTTP/2 connection is told (GOAWAY) not to start anything new, and by
        // default H2O then waits however long its streams take; this has it close the connection
        // once our own grace period is up.
        globalconf.http2.graceful_shutdown_timeout =
                std::chrono::duration_cast<std::chrono::milliseconds>(shutdown_grace).count();

        // Routing is done by HTTPS::on_headers(), so every request goes to the one handler.
        auto* host =
                h2o_config_register_host(&globalconf, h2o_iovec_init(H2O_STRLIT("default")), 65535);
        auto* path = h2o_config_register_path(host, "/", 0);
        auto* h = reinterpret_cast<handler*>(h2o_create_handler(path, sizeof(handler)));
        h->super.on_req = [](h2o_handler_t* self, h2o_req_t* req) {
            reinterpret_cast<handler*>(self)->impl->on_request(req);
            return 0;
        };
        h->super.supports_request_streaming = 1;
        h->impl = this;
    }

    ~Impl() {
        h2o_config_dispose(&globalconf);
        if (ssl_ctx)
            SSL_CTX_free(ssl_ctx);
    }

    void setup_tls(const std::filesystem::path& cert, const std::filesystem::path& key) {
        ssl_ctx = SSL_CTX_new(TLS_server_method());
        if (!ssl_ctx)
            throw std::runtime_error{"Failed to create TLS context: " + openssl_error()};
        // The same policy as uSockets applies for the uWebSockets backend.
        SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION);
        SSL_CTX_set_mode(ssl_ctx, SSL_MODE_RELEASE_BUFFERS);
        if (SSL_CTX_set_cipher_list(ssl_ctx, OPENSSL_TLS12_CIPHERS) != 1)
            throw std::runtime_error{"Failed to set TLS ciphers: " + openssl_error()};
        if (SSL_CTX_use_certificate_chain_file(ssl_ctx, cert.c_str()) != 1)
            throw std::runtime_error{"Failed to load TLS certificate: " + openssl_error()};
        if (SSL_CTX_use_PrivateKey_file(ssl_ctx, key.c_str(), SSL_FILETYPE_PEM) != 1)
            throw std::runtime_error{"Failed to load TLS key: " + openssl_error()};
        h2o_ssl_register_alpn_protocols(ssl_ctx, h2o_http2_alpn_protocols);
    }

    // Hands a response to the loop thread for `state`'s request.  Safe from any thread.
    void post(std::shared_ptr<request_state> state, rpc::Response response, bool force_close) {
        auto* msg = new reply_message{
                {}, new reply_payload{std::move(state), std::move(response), force_close}};
        std::lock_guard lock{replies_mutex};
        if (!receiving) {
            delete msg->payload;
            delete msg;
            return;
        }
        queued_replies++;
        h2o_multithread_send_message(&replies.super, &msg->super);
    }

    static void on_replies(h2o_multithread_receiver_t* r, h2o_linklist_t* messages) {
        auto& impl = *reinterpret_cast<receiver*>(r)->impl;
        while (!h2o_linklist_is_empty(messages)) {
            auto* msg = reinterpret_cast<reply_message*>(messages->next);
            h2o_linklist_unlink(&msg->super.link);
            std::unique_ptr<reply_payload> payload{msg->payload};
            delete msg;
            impl.queued_replies--;
            auto& state = *payload->state;
            if (!state.req || state.responded)
                continue;
            state.responded = true;
            impl.write(state.req, std::move(payload->response), payload->force_close);
            impl.finish_abandoned_body(state);
        }
    }

    // Asks H2O to shut `conn` down: on HTTP/2 that sends GOAWAY, so the client starts nothing new
    // on it; on HTTP/1.1 it does nothing (a response's `http1_is_persistent` does that job).
    // Asking twice would trip an assertion in H2O, so this only asks once.
    static void request_shutdown(h2o_conn_t* conn) {
        if (conn->state != H2O_CONN_STATE_SHUTDOWN)
            conn->callbacks->request_shutdown(conn);
    }

    // Writes `response` as the response to `req`, closing the connection afterwards if
    // `force_close`.  A body is handed to H2O in pieces, as it asks for them (see on_proceed()).
    // Loop thread only.
    void write(h2o_req_t* req, rpc::Response response, bool force_close) {
        auto* held = static_cast<held_response*>(
                h2o_mem_alloc_shared(&req->pool, sizeof(held_response), [](void* p) {
                    auto* held = static_cast<held_response*>(p);
                    if (held->conn)
                        held->conn->impl.end_download(*held);
                    held->~held_response();
                }));
        new (held) held_response{std::move(response), {}, nullptr};
        held->rendered = https.render(held->response);
        const auto& rendered = held->rendered;

        req->res.status = rendered.status.first;
        // The reason has to be NUL-terminated, which the view need not be.
        req->res.reason =
                h2o_strdup(&req->pool, rendered.status.second.data(), rendered.status.second.size())
                        .base;
        for (const auto& [name, value] : rendered.headers) {
            if (util::string_iequal(name, "server"))
                continue;
            auto lower = util::lowercase_ascii_string(name);
            auto lname = h2o_strdup(&req->pool, lower.data(), lower.size());
            h2o_add_header_by_str(
                    &req->pool,
                    &req->res.headers,
                    lname.base,
                    lname.len,
                    1,
                    name.c_str(),
                    value.data(),
                    value.size());
        }
        if (force_close || https.closing()) {
            req->http1_is_persistent = 0;
            request_shutdown(req->conn);
        }
        req->res.content_length = rendered.body.size();

        if (rendered.body.empty() ||
            h2o_memis(req->input.method.base, req->input.method.len, H2O_STRLIT("HEAD"))) {
            static h2o_generator_t no_body{nullptr, nullptr};
            h2o_start_response(req, &no_body);
            h2o_send(req, nullptr, 0, H2O_SEND_STATE_FINAL);
            return;
        }

        auto* gen = static_cast<response_generator*>(
                h2o_mem_alloc_pool(&req->pool, response_generator, 1));
        *gen = response_generator{
                {[](h2o_generator_t* g, h2o_req_t* req) {
                     auto& gen = *reinterpret_cast<response_generator*>(g);
                     gen.impl->on_proceed(req, *gen.held);
                 },
                 // H2O calls this if it abandons the response; end_download() then runs when the
                 // request is freed, as it does after a complete one.
                 [](h2o_generator_t*, h2o_req_t*) {}},
                this,
                held};
        held->conn = conn_for(req);
        held->conn->download.begin();
        arm(*held->conn, false);
        h2o_start_response(req, &gen->super);
        send_piece(req, *held);
    }

    // Hands H2O the next piece of `held`'s body.
    static void send_piece(h2o_req_t* req, held_response& held) {
        auto body = held.rendered.body;
        auto len = std::min(response_piece_size, body.size() - held.offset);
        auto piece = h2o_iovec_init(body.data() + held.offset, len);
        held.offset += len;
        held.in_flight = len;
        h2o_send(
                req,
                &piece,
                1,
                held.offset == body.size() ? H2O_SEND_STATE_FINAL : H2O_SEND_STATE_IN_PROGRESS);
    }

    // Called when H2O has finished writing out the last piece of `held`'s body and wants the next.
    // H2O also calls this when a write failed (as it will once a failed connection's socket is shut
    // down), so a response on a failed connection is ended as an error here, which makes H2O give
    // up on it and close the connection.
    void on_proceed(h2o_req_t* req, held_response& held) {
        auto& conn = *held.conn;
        auto now = TransferClock::clock::now();
        if (!conn.failed && !conn.download.received(held.in_flight, now)) {
            log_too_slow("response", conn.remote, conn.download, now);
            fail_connection(conn, false);
        }
        if (conn.failed) {
            held.in_flight = 0;
            h2o_send(req, nullptr, 0, H2O_SEND_STATE_ERROR);
            return;
        }
        held.in_flight = 0;
        arm(conn, false);
        send_piece(req, held);
    }

    // Stops counting `held`'s body against its connection's download rate, once H2O has finished
    // with the response, completely or not.
    void end_download(held_response& held) {
        auto& conn = *held.conn;
        auto now = TransferClock::clock::now();
        // The last piece went out without H2O asking for another, so it is only counted now.
        if (!conn.failed && held.in_flight)
            conn.download.received(held.in_flight, now);
        conn.download.end(now);
        arm(conn, false);
    }

    // Returns the state of `req`'s connection.
    std::shared_ptr<conn_state> conn_for(h2o_req_t* req) {
        if (auto it = conns_by_id.find(req->conn->id); it != conns_by_id.end())
            return it->second;

        std::shared_ptr<conn_state> conn;
        sockaddr_storage peer{}, local{};
        auto peer_len =
                req->conn->callbacks->get_peername(req->conn, reinterpret_cast<sockaddr*>(&peer));
        auto local_len =
                req->conn->callbacks->get_sockname(req->conn, reinterpret_cast<sockaddr*>(&local));
        if (peer_len && local_len)
            if (auto it = conns_by_addr.find(endpoints_key(peer, peer_len, local, local_len));
                it != conns_by_addr.end())
                conn = it->second;
        if (conn) {
            conn->id = req->conn->id;
            conns_by_id.emplace(req->conn->id, conn);
        } else
            // Not matched to its socket (which should not happen): it still gets the rate checks
            // made as data moves, but nothing to close it or time it out.
            conn = std::make_shared<conn_state>(*this, nullptr);
        conn->h2o_conn = req->conn;
        return conn;
    }

    // Returns the registry key of a connection, made from the addresses at either end of it.
    static std::string endpoints_key(
            const sockaddr_storage& peer,
            socklen_t peer_len,
            const sockaddr_storage& local,
            socklen_t local_len) {
        std::string key;
        key.append(reinterpret_cast<const char*>(&peer), peer_len);
        key.append(reinterpret_cast<const char*>(&local), local_len);
        return key;
    }

    // Arms the timer for `conn`'s upload or download window, or disarms it if that window is not
    // running.
    void arm(conn_state& conn, bool upload) {
        auto& clock = upload ? conn.upload : conn.download;
        auto& timer = (upload ? conn.upload_timer : conn.download_timer).timer;
        h2o_timer_unlink(&timer);
        if (conn.failed || !conn.sock || !clock.active())
            return;
        // One past the deadline, since the window only counts as over once the deadline has
        // passed.
        auto wait = std::chrono::ceil<std::chrono::milliseconds>(
                clock.deadline() - TransferClock::clock::now());
        h2o_timer_link(loop, std::max<int64_t>(wait.count(), 0) + 1, &timer);
    }

    static void on_window_timer(conn_timer& timer, bool upload) {
        auto& conn = *timer.conn;
        auto& clock = upload ? conn.upload : conn.download;
        if (conn.failed || !clock.active())
            return;
        auto now = TransferClock::clock::now();
        if (now <= clock.deadline())
            // The window moved on since the timer was set.
            return conn.impl.arm(conn, upload);
        if (!(upload && conn.failure_logged))
            log_too_slow(upload ? "body" : "response", conn.remote, clock, now);
        conn.impl.fail_connection(conn, upload);
    }

    // Cuts off a connection that was transferring too slowly, in either direction: every request on
    // it is abandoned, and the connection is closed.  After a slow upload the client is still
    // reading, so the requests it was uploading get a 408 and the rest a 503 before the connection
    // shuts down (GOAWAY on HTTP/2).  After a slow download nothing written now would reach the
    // client before everything already queued for it, so the socket is just closed.
    void fail_connection(conn_state& conn, bool upload) {
        if (conn.failed)
            return;
        conn.failed = true;
        h2o_timer_unlink(&conn.upload_timer.timer);
        h2o_timer_unlink(&conn.download_timer.timer);

        // Writing a response can free its request, and with it the request's entry in
        // `conn.requests`.
        std::vector<std::shared_ptr<request_state>> requests;
        for (auto* state : conn.requests)
            requests.push_back(state->shared_from_this());
        for (auto& state : requests) {
            // Workers skip a call that is aborted, and anything they still send is dropped.
            if (auto call = state->call.lock())
                call->aborted = true;
            bool was_uploading = state->uploading;
            end_upload(*state);
            state->reading.reset();
            if (upload && state->req && !state->responded) {
                state->responded = true;
                write(state->req,
                      was_uploading
                              ? HTTPS::body_rejected_response(HttpsCall::BodyResult::too_slow)
                              : error_response(http::SERVICE_UNAVAILABLE, "Connection dropped"sv),
                      true);
                finish_abandoned_body(*state);
            }
        }

        if (!conn.sock)
            return;
        if (upload) {
            if (conn.h2o_conn)
                request_shutdown(conn.h2o_conn);
        } else {
            // Closing with a zero linger time resets the connection, which frees the data queued
            // for it at once rather than leaving the kernel still trying to deliver it.  shutdown()
            // makes H2O notice straight away and close the socket itself.
            int fd = h2o_socket_get_fd(conn.sock);
            linger no_linger{1, 0};
            setsockopt(fd, SOL_SOCKET, SO_LINGER, &no_linger, sizeof(no_linger));
            ::shutdown(fd, SHUT_RDWR);
        }
    }

    // Tells H2O that we want no more of `state`'s body, once it has been answered.  Until then H2O
    // waits for us to ask for the rest, holding an HTTP/1.1 connection open until its own timeout.
    // Ending the body this way closes an HTTP/1.1 connection once the response is out, and over
    // HTTP/2 follows the response with RST_STREAM(NO_ERROR), which is how a server tells a client
    // to stop sending a body it no longer needs.
    static void finish_abandoned_body(request_state& state) {
        if (!state.body_abandoned || !state.req || !state.responded)
            return;
        state.body_abandoned = false;
        if (state.req->proceed_req)
            state.req->proceed_req(state.req, h2o_httpclient_error_is_eos);
    }

    // Starts counting `state`'s body against its connection's upload rate.
    void begin_upload(request_state& state, HttpsCall& call) {
        auto& conn = *state.conn;
        conn.upload.begin();
        state.uploading = true;
        call.use_upload_clock(std::shared_ptr<TransferClock>{state.conn, &conn.upload});
        arm(conn, true);
    }

    // Stops counting `state`'s body against its connection's upload rate, once its body has arrived
    // or will no longer be read.  Safe to call more than once.
    void end_upload(request_state& state) {
        if (!state.uploading)
            return;
        state.uploading = false;
        state.conn->upload.end();
        arm(*state.conn, true);
    }

    // Adds `chunk` to the call's body.  If the body is too large the request is answered and
    // reading it stops; if the connection's uploads are too slow the connection is cut off.  Either
    // way this returns false, and the request's body is not read any further.
    bool append(request_state& state, h2o_call& call, h2o_iovec_t chunk) {
        auto& conn = *state.conn;
        auto result = call.append_body({chunk.base, chunk.len});
        if (result == HttpsCall::BodyResult::ok) {
            arm(conn, true);
            return true;
        }
        // We won't ask for the rest of the body; if more is coming, H2O has to be told so once the
        // request has been answered.
        state.body_abandoned = state.req && state.req->proceed_req;
        switch (result) {
            case HttpsCall::BodyResult::ok: break;
            case HttpsCall::BodyResult::too_large:
                end_upload(state);
                state.reading.reset();
                call.reply(HTTPS::body_rejected_response(HttpsCall::BodyResult::too_large), true);
                return false;
            case HttpsCall::BodyResult::too_slow:
                // This runs inside H2O's body callback, where answering requests is best avoided,
                // so the connection is failed from the timer instead, on the next pass of the loop.
                // The core has logged it already.
                conn.failure_logged = true;
                state.reading.reset();
                if (conn.sock) {
                    h2o_timer_unlink(&conn.upload_timer.timer);
                    h2o_timer_link(loop, 0, &conn.upload_timer.timer);
                } else {
                    fail_connection(conn, true);
                }
                return false;
        }
        return false;
    }

    void on_request(h2o_req_t* req) {
        HttpsRequest request;
        request.method = std::string{req->method.base, req->method.len};
        // The path without its query string, as the other backends give it.
        auto path_len = std::min(req->input.path.len, req->input.query_at);
        request.uri = std::string{req->input.path.base, path_len};
        for (size_t i = 0; i < req->headers.size; i++) {
            const auto& h = req->headers.entries[i];
            request.headers[std::string{h.name->base, h.name->len}] =
                    std::string{h.value.base, h.value.len};
        }
        sockaddr_storage peer{};
        bool have_peer = req->conn->callbacks->get_peername(
                                 req->conn, reinterpret_cast<sockaddr*>(&peer)) != 0;
        request.set_remote(have_peer ? reinterpret_cast<const sockaddr*>(&peer) : nullptr);

        auto conn = conn_for(req);
        if (conn->remote.empty())
            conn->remote = request.remote_addr;
        if (conn->failed) {
            // A request the client sent before it heard that we gave up on the connection.
            write(req, error_response(http::SERVICE_UNAVAILABLE, "Connection dropped"sv), true);
            return;
        }

        if (auto immediate = https.on_headers(request)) {
            write(req, std::move(immediate->response), immediate->force_close);
            return;
        }

        auto state = std::make_shared<request_state>(*this, req, conn);
        auto* hook = static_cast<request_hook*>(
                h2o_mem_alloc_shared(&req->pool, sizeof(request_hook), [](void* p) {
                    auto* hook = static_cast<request_hook*>(p);
                    hook->state->impl.on_request_gone(*hook->state);
                    hook->~request_hook();
                }));
        new (hook) request_hook{state};
        live.emplace(state.get(), state);
        conn->requests.insert(state.get());

        auto call = std::make_shared<h2o_call>(https, state);
        call->request = std::move(request);
        state->call = call;
        begin_upload(*state, *call);

        // Whatever of the body has arrived so far is in req->entity.
        if (!append(*state, *call, req->entity))
            return;
        if (!req->proceed_req) {
            // The body was complete before we were called.
            end_upload(*state);
            https.dispatch(std::move(call));
            return;
        }
        state->reading = std::move(call);
        req->write_req.cb = [](void* ctx, int is_end_stream) {
            auto& state = *static_cast<request_state*>(ctx);
            state.impl.on_body(state, is_end_stream);
            return 0;
        };
        req->write_req.ctx = state.get();
        // Tells H2O we have taken what was in req->entity and want the rest.  This can call back
        // into on_body() before it returns, so nothing may follow it.
        req->proceed_req(req, nullptr);
    }

    void on_body(request_state& state, bool is_end_stream) {
        auto call = state.reading;
        if (!state.req)
            return;
        if (!call) {
            // More body for a request we have stopped reading: another stream's slow upload got
            // the connection cut off while this one was uploading too.
            if (!is_end_stream) {
                state.body_abandoned = true;
                finish_abandoned_body(state);
            }
            return;
        }
        auto* req = state.req;
        if (!append(state, *call, req->entity))
            return;
        if (is_end_stream) {
            end_upload(state);
            state.reading.reset();
            https.dispatch(std::move(call));
            return;
        }
        // As in on_request(), this can re-enter on_body() before it returns.
        req->proceed_req(req, nullptr);
    }

    // Called (on the loop thread) when H2O frees a request we were tracking: either it has been
    // answered, or the client went away.
    void on_request_gone(request_state& state) {
        end_upload(state);
        state.req = nullptr;
        live.erase(&state);
        state.conn->requests.erase(&state);
        if (!state.responded) {
            if (auto call = state.call.lock())
                call->aborted = true;
        }
        state.reading.reset();
    }

    static void on_accept(h2o_socket_t* listener, const char* err) {
        if (err)
            return;
        auto& impl = *static_cast<Impl*>(listener->data);
        while (auto* sock = h2o_evloop_socket_accept(listener)) {
            impl.open_sockets++;
            auto conn = std::make_shared<conn_state>(impl, sock);
            sockaddr_storage peer{}, local{};
            auto peer_len = h2o_socket_getpeername(sock, reinterpret_cast<sockaddr*>(&peer));
            auto local_len = h2o_socket_getsockname(sock, reinterpret_cast<sockaddr*>(&local));
            // A connection whose addresses can't be read can't be found by its requests, but is
            // still registered (under a key no request can produce) so that it is kept until it
            // closes.
            conn->addr_key = peer_len && local_len
                                   ? endpoints_key(peer, peer_len, local, local_len)
                                   : fmt::format("#{}", reinterpret_cast<uintptr_t>(sock));
            sock->on_close.cb = [](void* data) {
                auto& conn = *static_cast<conn_state*>(data);
                conn.impl.open_sockets--;
                conn.impl.on_connection_closed(conn);
            };
            sock->on_close.data = conn.get();
            auto key = conn->addr_key;
            impl.conns_by_addr[std::move(key)] = std::move(conn);
            h2o_accept(&impl.accept_ctx, sock);
        }
    }

    // Called when a connection's socket closes.
    void on_connection_closed(conn_state& conn) {
        conn.sock = nullptr;
        conn.h2o_conn = nullptr;
        h2o_timer_unlink(&conn.upload_timer.timer);
        h2o_timer_unlink(&conn.download_timer.timer);
        // Held here because dropping the registry entries may drop the last other reference.
        auto keep = conn.shared_from_this();
        if (conn.id)
            conns_by_id.erase(*conn.id);
        conns_by_addr.erase(conn.addr_key);
    }

    template <typename Pred>
    void run_until(Pred done, std::chrono::milliseconds timeout) {
        auto deadline = std::chrono::steady_clock::now() + timeout;
        while (!done() && std::chrono::steady_clock::now() < deadline)
            h2o_evloop_run(loop, 10);
    }

    void run(std::promise<void> ready) {
        // A write to a connection the client has closed raises SIGPIPE, which would kill the
        // process; blocked in this thread, it instead leaves the write failing with EPIPE, which
        // H2O handles.  Only this thread writes to H2O's sockets, so nothing else is affected.
        sigset_t pipe;
        sigemptyset(&pipe);
        sigaddset(&pipe, SIGPIPE);
        pthread_sigmask(SIG_BLOCK, &pipe, nullptr);

        loop = h2o_evloop_create();
        h2o_context_init(&ctx, loop, &globalconf);
        accept_ctx.ctx = &ctx;
        accept_ctx.hosts = globalconf.hosts;
        accept_ctx.ssl_ctx = ssl_ctx;
        h2o_multithread_register_receiver(ctx.queue, &replies.super, on_replies);
        {
            std::lock_guard lock{replies_mutex};
            receiving = true;
        }
        for (int fd : listen_fds) {
            auto* sock = h2o_evloop_socket_create(loop, fd, H2O_SOCKET_FLAG_DONT_READ);
            sock->data = this;
            h2o_socket_read_start(sock, on_accept);
            listeners.push_back(sock);
        }
        listen_fds.clear();
        ready.set_value();

        // H2O keeps freed buffers in per-thread caches for reuse, and expects to be given the
        // chance to trim them on every pass through the loop; the return value says how long the
        // loop may sleep before it needs that chance again.
        while (!stop_requested.load())
            h2o_evloop_run(loop, h2o_cleanup_thread(h2o_now(loop), &ctx));

        wind_down();
    }

    void wind_down() {
        log::trace(logcat, "closing {} listening sockets", listeners.size());
        for (auto* sock : listeners)
            h2o_socket_close(sock);
        listeners.clear();

        // Requests in flight get to finish, on connections that close once they have; HTTP/2
        // clients are told (GOAWAY) not to start anything new.
        https.set_closing();
        h2o_context_request_shutdown(&ctx);
        run_until([this] { return live.empty(); }, shutdown_grace);

        if (!live.empty())
            log::debug(
                    logcat, "failing {} HTTPS requests still in flight at shutdown", live.size());
        // Writing a response can free its request, and with it the request's entry in `live`.
        std::vector<std::shared_ptr<request_state>> in_flight;
        for (auto& [ptr, weak] : live)
            if (auto state = weak.lock())
                in_flight.push_back(std::move(state));
        for (auto& state : in_flight) {
            if (state->req && !state->responded) {
                state->responded = true;
                write(state->req,
                      error_response(http::SERVICE_UNAVAILABLE, "Server shutting down"sv),
                      true);
            }
        }
        h2o_context_close_idle_connections(&ctx, SIZE_MAX, 0);
        run_until([this] { return open_sockets == 0; }, shutdown_flush);

        {
            std::lock_guard lock{replies_mutex};
            receiving = false;
        }
        // Replies posted before that are still queued; the receiver must be empty before it can
        // be unregistered.  Their requests are gone, so delivering them just drops them.
        run_until([this] { return queued_replies == 0; }, shutdown_flush);
        h2o_multithread_unregister_receiver(ctx.queue, &replies.super);

        h2o_context_dispose(&ctx);
        // The loop can only be destroyed once nothing holds a timer on it, which a connection that
        // never closed still does.  This only happens at shutdown, so leaving the loop behind is
        // the lesser evil.
        if (open_sockets == 0)
            h2o_evloop_destroy(loop);
        else
            log::info(
                    logcat,
                    "HTTPS server shut down with {} connection(s) still open; not freeing its "
                    "event loop",
                    open_sockets);
        loop = nullptr;
        // Empties the per-thread caches completely, since they die with this thread.  (This is
        // what h2o_cleanup_thread(0, ...) does, but only on a thread's first call; it does nothing
        // once the periodic trimming above has run.)
        h2o_buffer_clear_recycle(1);
        h2o_socket_clear_recycle(1);
        h2o_mem_clear_recycle(&h2o_mem_pool_allocator, 1);
    }

    void start() {
        if (started)
            throw std::logic_error{"Cannot call HTTPS::start() more than once"};
        started = true;

        try {
            bind_all(bind, [this](const std::string& addr, uint16_t port, bool dual_stack) {
                listen_fds.push_back(open_listener(addr, port, dual_stack));
            });
        } catch (...) {
            for (int fd : listen_fds)
                close(fd);
            listen_fds.clear();
            throw;
        }

        for (int fd : listen_fds)
            ports.push_back(local_port(fd));

        std::promise<void> ready;
        auto ready_future = ready.get_future();
        thread = std::thread{[this, ready = std::move(ready)]() mutable { run(std::move(ready)); }};
        ready_future.get();
    }

    void shutdown(bool join) {
        if (!thread.joinable())
            return;
        if (!stopped) {
            log::trace(logcat, "initiating shutdown");
            stopped = true;
            stop_requested = true;
            // Wakes the loop so that it sees the flag.
            std::lock_guard lock{replies_mutex};
            if (receiving)
                h2o_multithread_send_message(&replies.super, nullptr);
        }
        if (join) {
            log::trace(logcat, "joining https server thread");
            thread.join();
            log::trace(logcat, "done shutdown");
        }
    }

    std::vector<uint16_t> ports;
};

namespace {

    conn_state::conn_state(HTTPS_H2O::Impl& impl, h2o_socket_t* sock) : impl{impl}, sock{sock} {
        h2o_timer_init(&upload_timer.timer, [](h2o_timer_t* t) {
            HTTPS_H2O::Impl::on_window_timer(*reinterpret_cast<conn_timer*>(t), true);
        });
        h2o_timer_init(&download_timer.timer, [](h2o_timer_t* t) {
            HTTPS_H2O::Impl::on_window_timer(*reinterpret_cast<conn_timer*>(t), false);
        });
    }

    conn_state::~conn_state() {
        h2o_timer_unlink(&upload_timer.timer);
        h2o_timer_unlink(&download_timer.timer);
    }

    h2o_call::~h2o_call() {
        if (replied || aborted)
            return;
        state->impl.post(state, HTTPS::busy_response(), false);
    }

    void h2o_call::send(rpc::Response response, bool force_close) {
        state->impl.post(state, std::move(response), force_close);
    }

}  // namespace

HTTPS_H2O::HTTPS_H2O(
        snode::ServiceNode& sn,
        rpc::RequestHandler& rh,
        rpc::RateLimiter& rl,
        BindAddresses bind,
        const std::filesystem::path& ssl_cert,
        const std::filesystem::path& ssl_key,
        crypto::legacy_keypair legacy_keys) :
        HTTPS{sn, rh, rl, std::move(legacy_keys)},
        impl_{std::make_unique<Impl>(*this, std::move(bind), ssl_cert, ssl_key)} {}

HTTPS_H2O::~HTTPS_H2O() {
    shutdown(true);
}

void HTTPS_H2O::start() {
    impl_->start();
}

void HTTPS_H2O::shutdown(bool join) {
    impl_->shutdown(join);
}

std::vector<uint16_t> HTTPS_H2O::listening_ports() const {
    return impl_->ports;
}

}  // namespace oxenss::server
