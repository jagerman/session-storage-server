
add_library(snode STATIC
    contacts.cpp
    network.cpp
    reachability_testing.cpp
    serialization.cpp
    service_node.cpp
    stats.cpp
    swarm.cpp)

target_link_libraries(snode
    PUBLIC
    oxenmq::oxenmq
    PRIVATE
    crypto
    http
    utils
    oxen::quic
    server
    logging
    rpc
    oxenc::oxenc
    sessiondep::libsodium)
