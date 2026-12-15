
add_library(rpc STATIC
    client_rpc_endpoints.cpp
    onion_processing.cpp
    oxend_rpc.cpp
    rate_limiter.cpp
    request_handler.cpp)

target_link_libraries(rpc
    PUBLIC
    nlohmann_json::nlohmann_json
    http  # request_handler.h includes http_client.h
    PRIVATE
    crypto
    server
    snode
    utils
    logging
    version

    oxenmq::oxenmq
    oxenc::oxenc
    sessiondep::libsodium)

if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    target_compile_definitions(rpc PUBLIC JSON_DIAGNOSTICS=1)
endif()
