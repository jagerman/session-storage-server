# Storage server testnet test suite

This directory contains a Python/pytest-based test repository to perform tests against the live Oxen
testnet.

Usage:

- Install python3-pytest, python3-nacl, python3-oxenc, python3-httpx and python3-h2, if not
  already installed.

- Run `py.test-3` to run the test suite.  By default requests go to the storage servers over HTTPS,
  which is what Session clients use.  HTTP/2 is offered, with HTTP/1.1 used if the server does not
  pick it.

- `py.test-3 --transport=https1` speaks only HTTP/1.1 over HTTPS, and `--transport=https2` fails
  any request that the server did not answer over HTTP/2.

- `py.test-3 --transport=quic` sends them over QUIC, which needs the `seshquic` Python bindings
  from libquic's `python/` directory (`pip install --user .` there).  The bt-encoded batch test and
  the message monitoring tests run only under QUIC, which carries bt bodies and monitoring; they
  are skipped over the HTTPS transports.

- `--exclude=<ed25519 pubkey>` keeps the tests away from a particular node.

- `--node=<ed25519 pubkey>` (or `ip:port` of either listener) does the opposite: that node becomes
  the entry point, test accounts are generated inside its swarm, and it is used first whenever a
  swarm member is picked, so that a run can be followed in that node's logs.

`transport.py` is where a new transport would be added.
