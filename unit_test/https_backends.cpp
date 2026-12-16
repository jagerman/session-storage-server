// End-to-end tests of the HTTPS listener, run against every backend compiled in, over every HTTP
// version it serves.  The point is parity: the same requests must produce the same status, headers
// and bodies whichever library is underneath, so that switching backends at runtime is invisible
// to clients.

#include <catch2/catch_test_macros.hpp>

#include <oxenss/crypto/channel_encryption.hpp>
#include <oxenss/crypto/keys.h>
#include <oxenss/http/http_client.h>
#include <oxenss/rpc/rate_limiter.h>
#include <oxenss/rpc/request_handler.h>
#include <oxenss/server/https.h>
#include <oxenss/server/omq.h>
#include <oxenss/server/server_certificates.h>
#include <oxenss/snode/service_node.h>
#include <oxenss/version.h>

#include <curl/curl.h>
#include <nlohmann/json.hpp>
#include <oxenc/base64.h>
#include <oxenc/hex.h>
#include <sodium.h>

#include <oxenss/common/format.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <deque>
#include <filesystem>
#include <functional>
#include <future>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

extern "C" {
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
}

#ifdef OXENSS_HTTPS_UWEBSOCKETS
#include <oxenss/server/https_uws.h>
#endif

#if defined(OXENSS_HTTPS_MICROHTTPD) && defined(__linux__)
#include <gnutls/gnutls.h>

#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <fstream>
#include <optional>
#include <sstream>
#endif

using namespace oxenss;
using namespace std::literals;

namespace {

struct temp_dir {
    std::filesystem::path path;
    temp_dir() :
            path{std::filesystem::temp_directory_path() /
                 "oxenss-https-test-{}"_format(std::random_device{}())} {
        std::filesystem::remove_all(path);
        std::filesystem::create_directories(path);
    }
    ~temp_dir() { std::filesystem::remove_all(path); }
};

struct test_keys {
    crypto::legacy_keypair legacy;
    crypto::ed25519_keypair ed25519;
    crypto::x25519_keypair x25519;

    test_keys() {
        unsigned char pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES];
        crypto_sign_keypair(pk, sk);
        std::string_view sk_view{reinterpret_cast<const char*>(sk), sizeof(sk)};
        // A legacy key is the 32-byte seed half of an ed25519 secret key.
        legacy = crypto::legacy_keypair::from_secret_bytes(sk_view.substr(0, 32));
        ed25519 = crypto::ed25519_keypair::from_secret_bytes(sk_view);
        unsigned char xsk[crypto_scalarmult_curve25519_BYTES];
        crypto_sign_ed25519_sk_to_curve25519(xsk, sk);
        x25519 = crypto::x25519_keypair::from_secret_bytes(
                {reinterpret_cast<const char*>(xsk), sizeof(xsk)});
    }
};

// Everything an HTTPS listener needs, wired up the way the daemon does it but with no oxend: the
// OxenMQ instance is started bare (so that inject_task() has worker threads) rather than through
// OMQ::init(), and force_start makes snode_ready() true.
struct test_node {
    temp_dir dir;
    test_keys keys;
    server::OMQ omq;
    snode::ServiceNode sn;
    crypto::ChannelEncryption ce;
    rpc::RequestHandler rh;
    rpc::RateLimiter rl;
    std::unique_ptr<server::HTTPS> https;
    uint16_t port;
    // The HTTP version the test's requests use, as a CURL_HTTP_VERSION_* value.
    long http_version = CURL_HTTP_VERSION_1_1;

    explicit test_node(server::HttpsBackend backend) :
            omq{keys.x25519, {}},
            sn{keys.legacy,
               snode::contact{
                       oxen::quic::ipv4{127, 0, 0, 1},
                       1,
                       2,
                       STORAGE_SERVER_VERSION,
                       keys.ed25519.pub,
                       keys.x25519.pub},
               omq,
               dir.path,
               /*db_slow_query=*/0ms,
               /*force_start=*/true,
               /*skip_bootstrap=*/true},
            ce{keys.x25519},
            rh{sn, ce, keys.ed25519.sec},
            rl{*omq} {
        auto cert = dir.path / "cert.pem", key = dir.path / "key.pem";
        generate_cert(cert, key);
        https = server::make_https(
                backend, sn, rh, rl, {{"127.0.0.1", 0, true}}, cert, key, keys.legacy);
        (*omq).start();
        https->start();
        port = https->listening_ports().at(0);
    }

    ~test_node() { https->shutdown(true); }

    std::string url(std::string_view path) const {
        return "https://127.0.0.1:{}{}"_format(port, path);
    }

    bool http2() const { return http_version != CURL_HTTP_VERSION_1_1; }

    // The status line a response with `code` should arrive with.  HTTP/2 has no reason phrase, so
    // checking this also confirms that HTTP/2 really was negotiated.
    std::string status_line(int code, std::string_view reason) const {
        return http2() ? "HTTP/2 {}"_format(code) : "HTTP/1.1 {} {}"_format(code, reason);
    }
};

// Whether the libcurl the tests are built against can speak HTTP/2 at all.  (A static build's
// isn't: session-deps builds it without nghttp2.)  Without it, curl quietly falls back to HTTP/1.1.
bool client_has_http2() {
    return curl_version_info(CURLVERSION_NOW)->features & CURL_VERSION_HTTP2;
}

// The HTTP versions to test each backend over: every version it serves that the test client can
// speak.
std::vector<long> http_versions(server::HttpsBackend backend) {
    std::vector<long> versions{CURL_HTTP_VERSION_1_1};
    if (backend == server::HttpsBackend::h2o) {
        if (client_has_http2())
            versions.push_back(CURL_HTTP_VERSION_2_0);
        else
            WARN("libcurl here has no HTTP/2 support; testing " << to_string(backend)
                                                                << " over HTTP/1.1 only");
    }
    return versions;
}

std::string_view version_name(long version) {
    return version == CURL_HTTP_VERSION_1_1 ? "HTTP/1.1" : "HTTP/2";
}

// libcurl initializes itself globally the first time a handle is created, which older versions
// cannot do safely while another thread is creating one, as the concurrent tests do.
const struct curl_global_guard {
    curl_global_guard() { curl_global_init(CURL_GLOBAL_DEFAULT); }
    ~curl_global_guard() { curl_global_cleanup(); }
} curl_global;

// A callback that supplies an upload's body: it puts up to `size` bytes into `buf` and sets `size`
// to the number it put there (0 at the end of the body), or returns false to abort the upload.
using read_callback = std::function<bool(char* buf, size_t& size)>;

// A blocking HTTPS request to a test node, made over the node's HTTP version.  It is a GET unless
// given a body with post() or upload().  Performing it again reuses its connection, as a
// keep-alive client does.
class test_request {
  public:
    test_request(const test_node& node, std::string_view path) : req{node.url(path)} {
        auto* curl = req.handle();
        // Our certificate is self-signed and not something a client can verify (see
        // server_certificates); real clients turn verification off the same way.
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
        curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, node.http_version);
        // Clients offer compression, which the backends could otherwise answer differently.
        curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
        // libcurl would otherwise hold back large and unknown-length bodies for up to a second
        // waiting for a 100 Continue, which would skew the timing of the slow-upload tests.
        req.add_header("Expect:");
    }

    // Makes the request a POST with `body` as its body.
    test_request& post(std::string body) {
        req.post(std::move(body));
        return *this;
    }

    // Adds a header line, such as "X-Loki-Long-Poll: 1", to the request.
    test_request& header(const std::string& line) {
        req.add_header(line);
        return *this;
    }

    // Makes the request a POST whose body comes from `read`, and whose length is not known in
    // advance: libcurl sends it chunked over HTTP/1.1, and over HTTP/2 as DATA frames without a
    // Content-Length.
    test_request& upload(read_callback read) {
        reader = std::move(read);
        auto* curl = req.handle();
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, curl_off_t{-1});
        curl_easy_setopt(
                curl,
                CURLOPT_READFUNCTION,
                +[](char* buf, size_t size, size_t nitems, void* self) -> size_t {
                    size_t len = size * nitems;
                    return static_cast<test_request*>(self)->reader(buf, len) ? len
                                                                              : CURL_READFUNC_ABORT;
                });
        curl_easy_setopt(curl, CURLOPT_READDATA, this);
        return *this;
    }

    // Performs the request, returning its response once it completes.
    http::Response perform() { return req.finish(curl_easy_perform(req.handle())); }

    CURL* handle() const { return req.handle(); }

    // Returns the response once the request has been performed through a multi handle with
    // `result` as its outcome.
    http::Response finish(CURLcode result) { return req.finish(result); }

  private:
    http::Request req;
    read_callback reader;
};

http::Response post(
        const test_node& node,
        std::string_view path,
        std::string body = "",
        const std::vector<std::string>& headers = {}) {
    test_request req{node, path};
    req.post(std::move(body));
    for (const auto& h : headers)
        req.header(h);
    return req.perform();
}

http::Response get(const test_node& node, std::string_view path) {
    return test_request{node, path}.perform();
}

// Performs all of `requests` at once through one multi handle, as a client with many requests in
// flight does, and returns their responses in the same order.
std::vector<http::Response> perform_all(std::deque<test_request>& requests) {
    http::curl_multi_ptr multi{curl_multi_init()};
    REQUIRE(multi);
    for (auto& r : requests)
        REQUIRE(curl_multi_add_handle(multi.get(), r.handle()) == CURLM_OK);
    for (int running = 1; running;) {
        REQUIRE(curl_multi_perform(multi.get(), &running) == CURLM_OK);
        if (running)
            REQUIRE(curl_multi_poll(multi.get(), nullptr, 0, 1000, nullptr) == CURLM_OK);
    }
    std::unordered_map<CURL*, CURLcode> results;
    int queued;
    while (CURLMsg* msg = curl_multi_info_read(multi.get(), &queued))
        if (msg->msg == CURLMSG_DONE)
            results[msg->easy_handle] = msg->data.result;
    std::vector<http::Response> responses;
    for (auto& r : requests) {
        curl_multi_remove_handle(multi.get(), r.handle());
        auto it = results.find(r.handle());
        REQUIRE(it != results.end());
        responses.push_back(r.finish(it->second));
    }
    return responses;
}

const std::string info_request = R"({"method":"info","params":{}})";

}  // namespace

TEST_CASE("https remote addresses", "[https]") {
    server::HttpsRequest req;

    SECTION("an IPv4 client on a dual-stack socket is reported as IPv4") {
        const std::array<uint8_t, 16> mapped{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4};
        req.set_remote(mapped);
        CHECK(req.remote_addr == "1.2.3.4");
        REQUIRE(req.remote_ip);
        CHECK(req.remote_ip->to_string() == "::ffff:1.2.3.4");
    }

    SECTION("from a socket address") {
        sockaddr_storage ss;
        CHECK(server::to_sockaddr("2001:db8::1", 443, ss) == sizeof(sockaddr_in6));
        req.set_remote(reinterpret_cast<const sockaddr*>(&ss));
        CHECK(req.remote_addr == "[2001:db8::1]");
        CHECK(server::to_sockaddr("1.2.3.4", 443, ss) == sizeof(sockaddr_in));
        req.set_remote(reinterpret_cast<const sockaddr*>(&ss));
        CHECK(req.remote_addr == "1.2.3.4");
        req.set_remote(static_cast<const sockaddr*>(nullptr));
        CHECK_FALSE(req.remote_ip);
    }

    SECTION("an invalid bind address is rejected") {
        sockaddr_storage ss;
        CHECK_THROWS_AS(server::to_sockaddr("not.an.address", 443, ss), std::invalid_argument);
    }
}

TEST_CASE("https binding", "[https]") {
    std::vector<std::string> opened;
    std::vector<bool> dual_stack;
    auto open = [&](const std::string& addr, uint16_t, bool dual) {
        // An IPv6 form, so that it does not count as something binding the IPv4 side.
        if (addr == "::bad")
            throw std::runtime_error{"nope"};
        opened.push_back(addr);
        dual_stack.push_back(dual);
    };

    SECTION("a failed optional address is tolerated") {
        server::bind_all({{"::", 1, true}, {"::bad", 1, false}}, open);
        CHECK(opened == std::vector<std::string>{"::"});
        // Nothing binds the IPv4 side, so the IPv6 listener can take it too.
        CHECK(dual_stack == std::vector<bool>{true});
    }

    SECTION("an IPv6 listener alongside an IPv4 one is IPv6 only") {
        server::bind_all({{"0.0.0.0", 1, true}, {"::", 1, true}}, open);
        CHECK(dual_stack == std::vector<bool>{false, false});
    }

    SECTION("a failed required address aborts startup") {
        CHECK_THROWS_AS(
                server::bind_all({{"::", 1, false}, {"::bad", 1, true}}, open), std::runtime_error);
    }

    SECTION("binding nothing at all aborts startup") {
        CHECK_THROWS_AS(server::bind_all({{"::bad", 1, false}}, open), std::runtime_error);
    }
}

TEST_CASE("https transfer clock", "[https]") {
    constexpr auto W = 20s;
    constexpr size_t BYTES = 1000;
    const auto t0 = server::TransferClock::clock::now();
    server::TransferClock c{W, BYTES};

    SECTION("a transfer must move a window's worth of bytes within the window") {
        c.begin(t0);
        CHECK(c.received(100, t0 + 5s));
        CHECK(c.received(100, t0 + W));
        CHECK_FALSE(c.received(1, t0 + W + 1ms));
    }

    SECTION("each window's worth of bytes extends the deadline from when it arrived") {
        c.begin(t0);
        CHECK(c.received(BYTES, t0 + 3s));
        CHECK(c.deadline() == t0 + 3s + W);
        CHECK(c.received(1, t0 + 3s + W));
        CHECK_FALSE(c.received(1, t0 + 3s + W + 1ms));
    }

    SECTION("the transfers of one connection count together") {
        // Two requests sharing a slow connection: neither alone moves a window's worth, but
        // together they do, so neither is cut off.
        c.begin(t0);
        c.begin(t0 + 1s);
        CHECK(c.received(BYTES / 2, t0 + 4s));
        CHECK(c.received(BYTES / 2, t0 + 5s));
        CHECK(c.received(1, t0 + 5s + W));
        CHECK_FALSE(c.end(t0 + 6s));
        CHECK(c.active());
        CHECK(c.end(t0 + 7s));
        CHECK_FALSE(c.active());
    }

    SECTION("the window pauses between transfers instead of starting again") {
        // A transfer that takes 15s to move far less than a window's worth uses up 15s of the
        // window; an hour later, the next transfer only gets the 5s that are left.
        c.begin(t0);
        CHECK(c.received(10, t0 + 15s));
        CHECK(c.end(t0 + 15s));
        auto t1 = t0 + 1h;
        c.begin(t1);
        CHECK(c.deadline() == t1 + 5s);
        CHECK(c.received(10, t1 + 5s));
        CHECK_FALSE(c.received(10, t1 + 5s + 1ms));
    }

    SECTION("a window that ran out while paused is still out when resumed") {
        c.begin(t0);
        CHECK(c.end(t0 + W + 5s));
        auto t1 = t0 + 1h;
        c.begin(t1);
        CHECK_FALSE(c.received(1, t1 + 1ms));
    }

    SECTION("a window's worth of bytes refills the paused time too") {
        c.begin(t0);
        CHECK(c.received(BYTES, t0 + 15s));
        CHECK(c.end(t0 + 16s));
        auto t1 = t0 + 1h;
        c.begin(t1);
        CHECK(c.deadline() == t1 + W - 1s);
    }

    SECTION("the current window is reported for logging") {
        c.begin(t0);
        CHECK(c.last_progress() == t0);
        CHECK(c.elapsed(t0 + 2s) == 2s);
        CHECK(c.received(100, t0 + 2s));
        CHECK(c.received(50, t0 + 3s));
        CHECK(c.window_bytes() == 150);
        CHECK(c.last_progress() == t0 + 3s);

        // Paused time does not count as elapsed.
        CHECK(c.end(t0 + 4s));
        CHECK(c.elapsed(t0 + 1h) == 4s);
        c.begin(t0 + 1h);
        CHECK(c.elapsed(t0 + 1h + 1s) == 5s);

        // A window's worth of bytes starts a new window.
        CHECK(c.received(BYTES, t0 + 1h + 2s));
        CHECK(c.window_bytes() == 0);
        CHECK(c.elapsed(t0 + 1h + 2s) == 0s);
        CHECK(c.last_progress() == t0 + 1h + 2s);

        // Bytes refused for arriving too late are not counted.
        CHECK_FALSE(c.received(100, t0 + 1h + 2s + W + 1ms));
        CHECK(c.window_bytes() == 0);
        CHECK(c.last_progress() == t0 + 1h + 2s);
    }
}

TEST_CASE("https backends", "[https]") {
    for (auto backend : server::available_https_backends()) {
        for (const auto& version : http_versions(backend)) {
            DYNAMIC_SECTION("backend " << to_string(backend) << " over " << version_name(version)) {
                test_node node{backend};
                node.http_version = version;
                REQUIRE(node.port != 0);

                SECTION("ping") {
                    auto r = post(node, "/ping_test/v1");
                    CHECK(r.status_code == 200);
                    CHECK(r.status_line == node.status_line(200, "OK"));
                    CHECK(r.headers["X-Oxen-Snode-Pubkey"] ==
                          oxenc::to_base64(node.keys.legacy.pub.view()));
                    CHECK(r.headers["Server"] ==
                          "Oxen Storage Server/" + std::string{STORAGE_SERVER_VERSION_STRING});
                    CHECK(r.headers["Content-Type"] == "text/plain");
                    CHECK(r.body.empty());
                    // An immediate reply (no body read) must not cost the client its connection.
                    CHECK(r.headers["Connection"] != "close");
                }

                SECTION("deprecated stats endpoint") {
                    auto r = get(node, "/get_stats/v1");
                    CHECK(r.status_code == 200);
                    CHECK(r.headers["Content-Type"] == "application/json");
                    auto j = nlohmann::json::parse(r.body);
                    CHECK(j["version"] == STORAGE_SERVER_VERSION_STRING);
                }

                SECTION("unknown routes") {
                    auto r = get(node, "/nope");
                    CHECK(r.status_code == 404);
                    CHECK(r.status_line == node.status_line(404, "Not Found"));
                    CHECK(r.headers["Content-Type"] == "text/plain");
                    CHECK(r.body == "GET /nope Not Found");

                    // Right path, wrong method:
                    r = get(node, "/storage_rpc/v1");
                    CHECK(r.status_code == 404);
                    CHECK(r.body == "GET /storage_rpc/v1 Not Found");
                }

                SECTION("storage rpc round trip through OMQ") {
                    auto r = post(node, "/storage_rpc/v1", info_request);
                    CHECK(r.status_code == 200);
                    CHECK(r.headers["Content-Type"] == "application/json");
                    auto j = nlohmann::json::parse(r.body);
                    CHECK(j.count("version"));
                }

                SECTION("short json body survives moving the rendered response") {
                    // A body of 15 bytes or fewer fits inside the std::string object itself, so a
                    // view of it does not survive the string being moved; longer bodies live in a
                    // separate buffer that moves with the string and so never showed the problem.
                    // Both backends move what render() returns before writing it.  (No round trip:
                    // a client request whose reply is that short needs the swarm, which this node
                    // doesn't have.)
                    rpc::Response resp{
                            http::OK, nlohmann::json{{"expiries", nlohmann::json::object()}}};
                    auto rendered = node.https->render(resp);
                    server::RenderedResponse moved = std::move(rendered);
                    CHECK(moved.body == R"({"expiries":{}})");
                    server::RenderedResponse assigned;
                    assigned = node.https->render(resp);
                    CHECK(assigned.body == R"({"expiries":{}})");
                }

                SECTION("obsolete long-poll header") {
                    auto r = post(node, "/storage_rpc/v1", info_request, {"X-Loki-Long-Poll: 1"});
                    CHECK(r.status_code == 410);
                }

                SECTION("onion request that does not parse") {
                    auto r = post(node, "/onion_req/v2", "this is not an onion request");
                    CHECK(r.status_code == 400);
                    CHECK(r.body.starts_with("Error parsing onion request"));
                }

                SECTION("body size limit applies to uploads of unknown length") {
                    // A body of unknown length is sent without a Content-Length (chunked over
                    // HTTP/1.1, plain DATA frames over HTTP/2), so there is nothing for the
                    // pre-body check to see, and this exercises the running-total enforcement while
                    // the body streams in.
                    std::string big(server::MAX_REQUEST_BODY_SIZE + 1, 'x');
                    size_t sent = 0;
                    auto r = test_request{node, "/onion_req/v2"}
                                     .upload([&](char* buf, size_t& size) {
                                         size = std::min(size, big.size() - sent);
                                         std::memcpy(buf, big.data() + sent, size);
                                         sent += size;
                                         return true;
                                     })
                                     .perform();
                    CHECK(r.status_code == 413);
                }

                SECTION("a body trickled in too slowly is cut off") {
                    // One byte every half second never goes quiet for long enough to trip an
                    // inactivity timeout, but falls far short of the minimum upload rate. Depending
                    // on the backend the client gets a 408, or (when the library's own timer gets
                    // there first, or it cannot answer mid-upload) its connection dropped.
                    // uWebSockets enforces its own, stricter, 10-second window first.
                    auto window = backend == server::HttpsBackend::uwebsockets
                                        ? std::chrono::steady_clock::duration{10s}
                                        : server::BODY_RECEIVE_WINDOW;
                    auto started = std::chrono::steady_clock::now();
                    auto r = test_request{node, "/onion_req/v2"}
                                     .upload([&](char* buf, size_t& size) {
                                         // The client side gives up eventually, so that a backend
                                         // that never cuts it off fails the test rather than
                                         // hanging it.
                                         if (std::chrono::steady_clock::now() - started >
                                             window + 20s)
                                             return false;
                                         std::this_thread::sleep_for(500ms);
                                         buf[0] = 'x';
                                         size = 1;
                                         return true;
                                     })
                                     .perform();
                    auto took = std::chrono::steady_clock::now() - started;
                    CHECK((r.status_code == 408 || r.status_code == 0));
                    CHECK(took >= window);
                    CHECK(took < window + 6s);
                }

                SECTION("a body that stops arriving is cut off") {
                    // Over HTTP/1.1, a client that sends part of a body and then nothing is cut off
                    // by each library's own timer, which is HTTPS_IDLE_TIMEOUT for each of them
                    // (uWebSockets' only checks every 4 seconds, so it can be up to that late).
                    // Over HTTP/2 the minimum upload rate's timer does it, once the window runs
                    // out.
                    auto expected = node.http2() ? std::chrono::steady_clock::
                                                           duration{server::BODY_RECEIVE_WINDOW}
                                                 : server::HTTPS_IDLE_TIMEOUT;
                    {
                        bool sent = false;
                        CURL* curl = curl_easy_init();
                        auto url = node.url("/onion_req/v2");
                        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
                        curl_easy_setopt(curl, CURLOPT_POST, 1L);
                        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, curl_off_t{1000});
                        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
                        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
                        curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, node.http_version);
                        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 40L);
                        // Sends 10 bytes of the promised 1000, then pauses the upload for good.
                        curl_easy_setopt(
                                curl,
                                CURLOPT_READFUNCTION,
                                +[](char* buf, size_t, size_t, void* p) -> size_t {
                                    auto& sent = *static_cast<bool*>(p);
                                    if (sent)
                                        return CURL_READFUNC_PAUSE;
                                    sent = true;
                                    std::memset(buf, 'x', 10);
                                    return 10;
                                });
                        curl_easy_setopt(curl, CURLOPT_READDATA, &sent);
                        curl_easy_setopt(
                                curl,
                                CURLOPT_WRITEFUNCTION,
                                +[](char*, size_t size, size_t n, void*) { return size * n; });
                        auto started = std::chrono::steady_clock::now();
                        auto rc = curl_easy_perform(curl);
                        auto took = std::chrono::steady_clock::now() - started;
                        long code = 0;
                        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
                        curl_easy_cleanup(curl);
                        CHECK((rc != CURLE_OK || code != 200));
                        CHECK(took >= expected);
                        CHECK(took < expected + 6s);
                    }
                }

                SECTION("keep-alive") {
                    test_request req{node, "/storage_rpc/v1"};
                    req.post(info_request);
                    for (int i = 0; i < 3; i++) {
                        auto r = req.perform();
                        CHECK(r.status_code == 200);
                        CHECK(r.headers["Connection"] != "close");
                    }
                }

                SECTION("many requests in flight from one client") {
                    // Over HTTP/2 these share one multiplexed connection, which is what the HTTP/2
                    // backend is for; over HTTP/1.1 the client opens as many connections as it
                    // needs.
                    constexpr int requests = 20;
                    std::deque<test_request> reqs;
                    for (int i = 0; i < requests; i++)
                        reqs.emplace_back(node, "/storage_rpc/v1").post(info_request);
                    auto responses = perform_all(reqs);
                    REQUIRE(responses.size() == requests);
                    for (const auto& r : responses) {
                        CHECK(r.status_code == 200);
                        CHECK(r.status_line == node.status_line(200, "OK"));
                    }
                }

                SECTION("concurrent requests") {
                    constexpr int threads = 8, per_thread = 10;
                    std::atomic<int> ok{0}, total{0};
                    std::vector<std::thread> pool;
                    for (int t = 0; t < threads; t++)
                        pool.emplace_back([&] {
                            for (int i = 0; i < per_thread; i++) {
                                auto r = post(node, "/storage_rpc/v1", info_request);
                                total++;
                                if (r.status_code == 200)
                                    ok++;
                            }
                        });
                    for (auto& t : pool)
                        t.join();
                    CHECK(total == threads * per_thread);
                    CHECK(ok == threads * per_thread);
                }
            }
        }
    }
}

namespace {

// A TCP socket on a loopback port that leaves the connections made to it in the kernel's backlog,
// never accepting or reading from them, so that a client's TLS handshake goes unanswered.
struct silent_listener {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    uint16_t port = 0;

    silent_listener() {
        REQUIRE(fd >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE(bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        REQUIRE(listen(fd, 8) == 0);
        socklen_t len = sizeof(addr);
        REQUIRE(getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        port = ntohs(addr.sin_port);
    }
    ~silent_listener() { close(fd); }

    std::string url() const { return "https://127.0.0.1:{}/"_format(port); }
};

// Makes a POST through `client` the way the daemon's reachability tests do, and waits for its
// response.
http::Response client_post(
        http::Client& client,
        std::string url,
        std::string body = "",
        std::chrono::milliseconds timeout = 5s,
        bool verify = false) {
    // Shared with the callback so that it has somewhere to deliver a late response if the wait
    // below gives up.
    auto result = std::make_shared<std::promise<http::Response>>();
    auto response = result->get_future();
    client.post(
            [result](http::Response r) { result->set_value(std::move(r)); },
            std::move(url),
            std::move(body),
            timeout,
            std::nullopt,
            !verify);
    REQUIRE(response.wait_for(timeout + 5s) == std::future_status::ready);
    return response.get();
}

}  // namespace

TEST_CASE("http client", "[https]") {
    oxen::quic::Loop loop;
    http::Client client{loop};

    for (auto backend : server::available_https_backends()) {
        DYNAMIC_SECTION("to backend " << to_string(backend)) {
            test_node node{backend};

            SECTION("ping") {
                auto r = client_post(client, node.url("/ping_test/v1"));
                CHECK(r.error == CURLE_OK);
                CHECK(r.error_message.empty());
                CHECK(r.status_code == 200);
                // libcurl negotiates HTTP/2 with a backend that serves it, and an HTTP/2 status
                // line has no reason phrase.
                if (r.status_line.starts_with("HTTP/2"))
                    CHECK(r.reason.empty());
                else
                    CHECK(r.reason == "OK");
                // HTTP/2 header names arrive in lower case; looking them up must not care.
                CHECK(r.headers["X-Oxen-Snode-Pubkey"] ==
                      oxenc::to_base64(node.keys.legacy.pub.view()));
                CHECK(r.headers.count("x-oxen-snode-pubkey") == 1);
                CHECK(r.body.empty());
                CHECK(r.url == node.url("/ping_test/v1"));
            }

            SECTION("request and response bodies") {
                auto r = client_post(
                        client, node.url("/onion_req/v2"), "this is not an onion request");
                CHECK(r.error == CURLE_OK);
                CHECK(r.status_code == 400);
                CHECK(r.body.starts_with("Error parsing onion request"));
            }

            SECTION("certificate verification") {
                // Our certificate is self-signed, so a client that verifies it must refuse it.
                auto r = client_post(client, node.url("/ping_test/v1"), "", 5s, /*verify=*/true);
                CHECK(r.error != CURLE_OK);
                CHECK_FALSE(r.error_message.empty());
                CHECK(r.status_code == 0);
            }
        }
    }

    SECTION("connection refused") {
        uint16_t port;
        {
            silent_listener closed;
            port = closed.port;
        }
        auto r = client_post(client, "https://127.0.0.1:{}/"_format(port));
        CHECK(r.error == CURLE_COULDNT_CONNECT);
        CHECK_FALSE(r.error_message.empty());
        CHECK(r.status_code == 0);
    }

    SECTION("timeout") {
        silent_listener silent;
        auto started = std::chrono::steady_clock::now();
        auto r = client_post(client, silent.url(), "", 500ms);
        auto took = std::chrono::steady_clock::now() - started;
        CHECK(r.error == CURLE_OPERATION_TIMEDOUT);
        CHECK(took >= 500ms);
        CHECK(took < 3s);
    }

    SECTION("pending requests are dropped when the client is destroyed") {
        silent_listener silent;
        std::atomic<bool> called{false};
        {
            http::Client doomed{loop};
            doomed.post(
                    [&called](http::Response) { called = true; },
                    silent.url(),
                    "",
                    10s,
                    std::nullopt,
                    true);
            std::this_thread::sleep_for(200ms);
        }
        std::this_thread::sleep_for(200ms);
        CHECK_FALSE(called);
    }
}

// The upload window pauses between requests rather than starting again, so a client can't get
// around the minimum rate by trickling its data into a series of requests on one connection: the
// second request only gets what the first left of the window.
TEST_CASE("https backend - the upload window carries over between requests", "[https]") {
    for (auto backend : server::available_https_backends()) {
        // uWebSockets applies its own fixed rule to each request (see BODY_RECEIVE_WINDOW).
        if (backend == server::HttpsBackend::uwebsockets)
            continue;
        for (const auto& version : http_versions(backend)) {
            DYNAMIC_SECTION("backend " << to_string(backend) << " over " << version_name(version)) {
                test_node node{backend};
                node.http_version = version;

                constexpr auto first_takes = 12s;
                test_request req{node, "/storage_rpc/v1"};
                std::chrono::steady_clock::time_point started;
                bool finish = true;
                // A byte every half second; the first request stops after `first_takes`, while the
                // second one would go on until the test gives up on it.
                req.upload([&](char* buf, size_t& size) {
                    auto now = std::chrono::steady_clock::now();
                    if (finish && now - started >= first_takes) {
                        size = 0;
                        return true;
                    }
                    if (now - started > first_takes + 20s)
                        return false;
                    std::this_thread::sleep_for(500ms);
                    buf[0] = 'x';
                    size = 1;
                    return true;
                });

                started = std::chrono::steady_clock::now();
                auto first = req.perform();
                // The body is nonsense, but it arrived, and that is all that matters here.
                CHECK(first.status_code == 400);

                finish = false;
                started = std::chrono::steady_clock::now();
                auto second = req.perform();
                auto took = std::chrono::steady_clock::now() - started;
                CHECK((second.error != CURLE_OK || second.status_code == 408));
                auto left = server::BODY_RECEIVE_WINDOW - first_takes;
                CHECK(took >= left);
                CHECK(took < left + 5s);
            }
        }
    }
}

#ifdef OXENSS_HTTPS_UWEBSOCKETS

// uWebSockets keeps its event loop in a thread_local, freed when the server thread exits, but a
// response to a request still in flight at shutdown (an onion request forwarded to another node,
// say) arrives afterwards on an OMQ worker and is handed to that loop.  It must be dropped rather
// than queued into freed memory.
TEST_CASE("https backend - uWebSockets drops work handed to it after shutdown", "[https]") {
    test_node node{server::HttpsBackend::uwebsockets};
    auto& uws = dynamic_cast<server::HTTPS_uWS&>(*node.https);
    node.https->shutdown(true);

    bool ran = false;
    uws.run_on_loop([&ran] { ran = true; });
    CHECK_FALSE(ran);
}

#endif

#ifdef OXENSS_HTTPS_H2O

// A storage RPC request for a method whose name is `size` bytes long.  Nothing answers to that
// name, and the error echoes it back, which makes a response of about the same size: the tests' way
// of getting a large response out of a node with nothing stored.
std::string big_response_request(size_t size) {
    return R"({"method":")" + std::string(size, 'x') + R"(","params":{}})";
}

// Sets a small receive buffer on curl's socket before it connects, so that a client reading slowly
// does not have megabytes queued up in its own kernel.
int small_receive_buffer(void*, curl_socket_t fd, curlsocktype) {
    int size = 16 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    return CURL_SOCKOPT_OK;
}

// Several uploads on one HTTP/2 connection, each sending a byte every half second: far too slow
// together, so the connection is cut off once its upload window runs out, and every one of them
// fails at once rather than each waiting for its own next byte.
TEST_CASE("https backend - H2O fails every slow upload on a connection together", "[https]") {
    if (!client_has_http2())
        SKIP("the client's libcurl has no HTTP/2 support");
    test_node node{server::HttpsBackend::h2o};
    node.http_version = CURL_HTTP_VERSION_2TLS;

    constexpr int count = 4;
    struct trickle {
        std::chrono::steady_clock::time_point next;
    };
    std::deque<test_request> reqs;
    std::array<trickle, count> trickles;
    http::curl_multi_ptr multi{curl_multi_init()};
    // Waiting for the first connection's HTTP/2 negotiation, and allowing only one, puts every
    // request on the same connection.
    curl_multi_setopt(multi.get(), CURLMOPT_MAX_HOST_CONNECTIONS, 1L);
    for (int i = 0; i < count; i++) {
        auto& req = reqs.emplace_back(node, "/onion_req/v2");
        auto* curl = req.handle();
        curl_easy_setopt(curl, CURLOPT_PIPEWAIT, 1L);
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, curl_off_t{-1});
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 60L);
        // Sends a byte whenever the next one is due, and otherwise pauses the upload until the loop
        // below unpauses it.
        curl_easy_setopt(
                curl, CURLOPT_READFUNCTION, +[](char* buf, size_t, size_t, void* p) -> size_t {
                    auto& t = *static_cast<trickle*>(p);
                    auto now = std::chrono::steady_clock::now();
                    if (now < t.next)
                        return CURL_READFUNC_PAUSE;
                    t.next = now + 500ms;
                    buf[0] = 'x';
                    return 1;
                });
        curl_easy_setopt(curl, CURLOPT_READDATA, &trickles[i]);
        REQUIRE(curl_multi_add_handle(multi.get(), curl) == CURLM_OK);
    }

    auto started = std::chrono::steady_clock::now();
    std::unordered_map<CURL*, std::chrono::steady_clock::duration> finished_after;
    for (int running = count; running;) {
        REQUIRE(curl_multi_perform(multi.get(), &running) == CURLM_OK);
        int queued;
        while (CURLMsg* msg = curl_multi_info_read(multi.get(), &queued))
            if (msg->msg == CURLMSG_DONE)
                finished_after[msg->easy_handle] = std::chrono::steady_clock::now() - started;
        if (running) {
            REQUIRE(curl_multi_poll(multi.get(), nullptr, 0, 100, nullptr) == CURLM_OK);
            for (auto& r : reqs)
                curl_easy_pause(r.handle(), CURLPAUSE_CONT);
        }
    }

    long connects = 0;
    for (auto& r : reqs) {
        long n = 0;
        curl_easy_getinfo(r.handle(), CURLINFO_NUM_CONNECTS, &n);
        connects += n;
        curl_multi_remove_handle(multi.get(), r.handle());
        auto resp = r.finish(CURLE_OK);
        CHECK(resp.status_code == 408);
        auto took = finished_after.at(r.handle());
        CHECK(took >= server::BODY_RECEIVE_WINDOW);
        CHECK(took < server::BODY_RECEIVE_WINDOW + 5s);
    }
    CHECK(connects == 1);
}

// A client taking a large response far more slowly than RESPONSE_SEND_WINDOW allows is cut off once
// the window runs out, its connection reset rather than left to drain.  The response has to be
// bigger than the kernel will buffer: over loopback a socket's send buffer grows to several
// megabytes, and a response that fits in it is finished as far as H2O is concerned, with only the
// kernel left delivering it.
TEST_CASE("https backend - H2O cuts off a response that drains too slowly", "[https]") {
    for (const auto& version : http_versions(server::HttpsBackend::h2o)) {
        DYNAMIC_SECTION("over " << version_name(version)) {
            test_node node{server::HttpsBackend::h2o};
            node.http_version = version;

            test_request req{node, "/storage_rpc/v1"};
            req.post(big_response_request(9'000'000));
            auto* curl = req.handle();
            curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, small_receive_buffer);
            curl_easy_setopt(curl, CURLOPT_MAX_RECV_SPEED_LARGE, curl_off_t{2000});
            curl_easy_setopt(curl, CURLOPT_TIMEOUT, 90L);
            auto started = std::chrono::steady_clock::now();
            auto r = req.perform();
            auto took = std::chrono::steady_clock::now() - started;
            CHECK(r.error != CURLE_OK);
            CHECK(r.error != CURLE_OPERATION_TIMEDOUT);
            CHECK(took >= server::RESPONSE_SEND_WINDOW);
            CHECK(took < server::RESPONSE_SEND_WINDOW + 10s);
        }
    }
}

// A client taking a large response slowly, but still above the minimum rate, gets all of it, even
// though H2O only sees its progress in bursts as the kernel's send buffer drains.
TEST_CASE("https backend - H2O lets a slow response above the minimum rate finish", "[https]") {
    for (const auto& version : http_versions(server::HttpsBackend::h2o)) {
        DYNAMIC_SECTION("over " << version_name(version)) {
            test_node node{server::HttpsBackend::h2o};
            node.http_version = version;

            constexpr size_t size = 700'000;
            test_request req{node, "/storage_rpc/v1"};
            req.post(big_response_request(size));
            auto* curl = req.handle();
            curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, small_receive_buffer);
            // Twice the minimum rate.
            curl_easy_setopt(curl, CURLOPT_MAX_RECV_SPEED_LARGE, curl_off_t{20 * 1024});
            auto r = req.perform();
            CHECK(r.error == CURLE_OK);
            CHECK(r.status_code == 400);
            CHECK(r.body.size() > size);
        }
    }
}

// A request still uploading its body when the server shuts down holds its connection open; H2O
// must not wait on it forever, nor free the request while we still refer to it.  The client gets
// a 503 (or its connection closed) once the shutdown grace period runs out.
TEST_CASE("https backend - H2O shuts down with a request still uploading", "[https]") {
    for (const auto& version : http_versions(server::HttpsBackend::h2o)) {
        DYNAMIC_SECTION("over " << version_name(version)) {
            test_node node{server::HttpsBackend::h2o};
            node.http_version = version;

            std::promise<void> uploading;
            std::atomic<bool> stop{false};
            std::thread client{[&] {
                bool first = true;
                auto r = test_request{node, "/onion_req/v2"}
                                 .upload([&](char* buf, size_t& size) {
                                     if (first) {
                                         first = false;
                                         uploading.set_value();
                                     }
                                     if (stop)
                                         return false;
                                     std::this_thread::sleep_for(10ms);
                                     buf[0] = 'x';
                                     size = 1;
                                     return true;
                                 })
                                 .perform();
                CHECK(r.status_code != 200);
            }};

            uploading.get_future().wait();
            std::this_thread::sleep_for(200ms);
            auto started = std::chrono::steady_clock::now();
            node.https->shutdown(true);
            auto took = std::chrono::steady_clock::now() - started;
            stop = true;
            client.join();
            CHECK(took < 10s);
        }
    }
}

#endif

#if defined(OXENSS_HTTPS_MICROHTTPD) && defined(__linux__)

namespace {

// CPU time consumed so far, in milliseconds, by the thread of this process named `name`.
std::optional<long> thread_cpu_ms(std::string_view name) {
    for (const auto& task : std::filesystem::directory_iterator{"/proc/self/task"}) {
        std::string comm;
        std::getline(std::ifstream{task.path() / "comm"}, comm);
        if (comm != name)
            continue;
        std::string stat;
        std::getline(std::ifstream{task.path() / "stat"}, stat);
        // The fields after the parenthesised name are whitespace separated, starting at field 3;
        // utime and stime are fields 14 and 15.
        std::istringstream fields{stat.substr(stat.rfind(')') + 2)};
        std::string tok;
        long ticks = 0;
        for (int field = 3; fields >> tok && field <= 15; field++)
            if (field >= 14)
                ticks += std::stol(tok);
        return ticks * 1000 / sysconf(_SC_CLK_TCK);
    }
    return std::nullopt;
}

}  // namespace

// libmicrohttpd's epoll mode left a connection whose TLS handshake was waiting on the client on
// its ready list, so it polled with a zero timeout and re-ran the handshake continuously until
// the client's next flight arrived; a client that never finished kept it spinning until the
// connection timeout.  session-deps carries a patch for it; this makes sure it stays fixed.
TEST_CASE("https backend - a stalled TLS handshake does not spin libmicrohttpd", "[https]") {
    test_node node{server::HttpsBackend::microhttpd};

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(node.port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE(connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    REQUIRE(fcntl(fd, F_SETFL, O_NONBLOCK) == 0);

    // Send the ClientHello and then never send anything else: the server answers with its flight
    // and is left waiting for our Finished.
    gnutls_certificate_credentials_t cred;
    REQUIRE(gnutls_certificate_allocate_credentials(&cred) == 0);
    gnutls_session_t session;
    REQUIRE(gnutls_init(&session, GNUTLS_CLIENT | GNUTLS_NONBLOCK) == 0);
    REQUIRE(gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, cred) == 0);
    REQUIRE(gnutls_set_default_priority(session) == 0);
    gnutls_transport_set_int(session, fd);
    REQUIRE(gnutls_handshake(session) == GNUTLS_E_AGAIN);
    std::this_thread::sleep_for(200ms);

    auto before = thread_cpu_ms("MHD-single");
    REQUIRE(before);
    std::this_thread::sleep_for(500ms);
    auto after = thread_cpu_ms("MHD-single");
    REQUIRE(after);
    // Waiting on the client costs nothing; the spin burns the whole interval.
    CHECK(*after - *before < 50);

    gnutls_deinit(session);
    gnutls_certificate_free_credentials(cred);
    close(fd);
}

#endif

// Throughput/latency comparison of the backends on loopback.  Everything but the HTTP/TLS layer
// is identical between them, so this isolates exactly the thing the runtime switch changes.
// Hidden from normal runs; invoke with:  ./Test "[https-bench]"
TEST_CASE("https backend benchmark", "[.][https-bench]") {
    using clock = std::chrono::steady_clock;
    using namespace std::chrono;

    struct scenario {
        const char* name;
        std::string_view path;
        std::string body;
        int threads;
        int requests;    // total, split across threads
        bool keepalive;  // one connection per thread, or a fresh TLS handshake per request
    };
    const std::vector<scenario> scenarios{
            {"ping, keep-alive, 1 thread", "/ping_test/v1", "", 1, 2000, true},
            {"ping, keep-alive, 16 threads", "/ping_test/v1", "", 16, 8000, true},
            {"info via OMQ, keep-alive, 16 threads",
             "/storage_rpc/v1",
             info_request,
             16,
             8000,
             true},
            {"ping, new connection each, 8 threads", "/ping_test/v1", "", 8, 800, false},
    };

    fmt::print(
            stderr,
            "\n{:<40} {:>20} {:>10} {:>10} {:>10}\n",
            "scenario",
            "backend",
            "req/s",
            "p50 ms",
            "p99 ms");

    for (auto backend : server::available_https_backends()) {
        for (const auto& version : http_versions(backend)) {
            test_node node{backend};
            node.http_version = version;
            // Everything comes from 127.0.0.1, which the per-IP limiter would otherwise cut off.
            node.rl.set_client_limiting(false);
            for (const auto& sc : scenarios) {
                std::mutex mu;
                std::vector<double> latencies;
                latencies.reserve(sc.requests);
                std::atomic<int> failures{0};
                const int per_thread = sc.requests / sc.threads;

                auto worker = [&] {
                    std::vector<double> mine;
                    mine.reserve(per_thread);
                    std::optional<test_request> session;
                    if (sc.keepalive)
                        session.emplace(node, sc.path).post(sc.body);
                    for (int i = 0; i < per_thread; i++) {
                        auto t0 = clock::now();
                        auto r = session ? session->perform() : post(node, sc.path, sc.body);
                        mine.push_back(duration<double, std::milli>(clock::now() - t0).count());
                        if (r.status_code != 200)
                            failures++;
                    }
                    std::lock_guard lock{mu};
                    latencies.insert(latencies.end(), mine.begin(), mine.end());
                };

                auto start = clock::now();
                std::vector<std::thread> pool;
                for (int t = 0; t < sc.threads; t++)
                    pool.emplace_back(worker);
                for (auto& t : pool)
                    t.join();
                auto elapsed = duration<double>(clock::now() - start).count();

                std::ranges::sort(latencies);
                auto pct = [&](double p) {
                    return latencies[std::min(latencies.size() - 1, size_t(p * latencies.size()))];
                };
                fmt::print(
                        stderr,
                        "{:<40} {:>20} {:>10.0f} {:>10.2f} {:>10.2f}{}\n",
                        sc.name,
                        "{} {}"_format(to_string(backend), version_name(version)),
                        latencies.size() / elapsed,
                        pct(0.50),
                        pct(0.99),
                        failures ? fmt::format("   ({} failed!)", failures.load()) : "");
                CHECK(failures == 0);
            }
        }
    }
}
