# RustDesk direct-only runtime smoke (Ubuntu 24.04)

`smoke.py` uses only Python's standard library. It runs an already-built, uninstalled **non-Flutter** `target/debug/rustdesk --server` under `strace -f -e trace=network`, with private HOME and XDG directories. It implements the small protobuf subset needed for a real RustDesk TCP password challenge and file-transfer login; no protoc or Python protobuf package is needed. It never prints IDs, passwords, tokens, raw logs, packets, or traces. All child output is redirected into private files; the process group is stopped on completion or failure.

Use a fresh disposable runner with no RustDesk process or `/tmp/RustDesk-<uid>` / `/tmp/RustDesk-service` directory. HOME does not isolate these UID-scoped IPC paths. The script refuses existing namespaces rather than taking over another server. Do not run parallel smoke instances as the same UID. Keep the executable outside `/usr` and `/nix/store`: installed Linux builds restrict IPC to the matching executable.

## Commands

Build RustDesk separately using the repository's Linux dependencies, for example `cargo build --locked --features linux-pkg-config --bin rustdesk`. This script does not build or modify the checkout.

```sh
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends python3 strace xvfb xauth
python3 /path/to/direct-only-validation/smoke.py --self-test
xvfb-run -a python3 /path/to/direct-only-validation/smoke.py \
  --binary "$PWD/target/debug/rustdesk"
```

The binary's shared-library dependencies must already be installed (the `linux-pkg-config` build job normally installs them).

Defaults: each quiet observation lasts 5 seconds, with 1 second allowed after an enable operation for in-flight cancellation to settle. Increase bounded observation coverage with `--observe-seconds 15`. Exit 0 means all implemented checks passed; exit 1 means failure.

Diagnostics are created with umask 077 and deleted by default. For private debugging only, `--private-dir /absolute/new/directory` retains them (directory must not already exist). Do not upload this directory, HOME, raw logs, or strace files as public CI artifacts. The script prints only fixed case names and safe reasons, never exception payloads or diagnostic paths.

## Checks

- Cold startup reads `[options] direct-only = 'Y'` and `direct-server = 'N'`; port 21118 remains closed.
- IPC enables `direct-server` without disabling direct-only: default port 21118 becomes reachable.
- IPC changes `direct-access-port`: the custom port opens and default port closes.
- A random temporary password and salt are written into private test configuration. The smoke client reads the server's actual challenge, computes the RustDesk password proof, sends a FileTransfer LoginRequest, and requires a successful LoginResponse. It keeps this authenticated file-transfer session alive with protocol heartbeat round trips.
- While that session remains open, IPC sets direct-only to `N`: a TCP/UDP sentinel at the configured loopback rendezvous endpoint must receive an attempt. Both a sentinel observation and the application's trace must prove this positive control. The heartbeat must still round-trip.
- IPC re-enables direct-only: after the settling window, the sentinel stays quiet and the network trace contains no unapproved connect/send syscall. The authenticated session must still round-trip heartbeats.
- Removing the direct-only key also resumes rendezvous attempts, verifying absent option defaults off through the actual runtime option reader; the same session remains responsive after re-enabling.
- The direct listener remains reachable across mode toggles; independently disabling direct-server closes new listener access, while the established authenticated session remains responsive.
- The traced process stays alive and private logs contain no panic/fatal markers.

Quiet windows reject all Internet-family connect/send attempts, including DNS, UDP, TCP, IPv6 and connected sends with NULL destination. Direct-listener replies to the test's loopback clients are allowed only when the local port matches a tested direct port. UNIX IPC and netlink are allowed; known local DNS resolver sockets are not. Unknown outbound descriptors fail closed. Initial config uses `.invalid` rendezvous/relay hostnames so unwanted resolution is observable. This is syscall evidence over bounded observation windows, not a proof for all times or every client operation.

## Skipped coverage and limits

This smoke verifies authenticated RustDesk file-transfer login and a protocol heartbeat on the resulting session. It does not verify actual directory-listing contents or file upload/download, desktop screen/input operation, GUI-client routing, or client-only WebRTC paths. It does not claim that no other network mechanism exists beyond `trace=network` (for example, `write` to an already-connected descriptor is outside that syscall set, though outbound connections and initial connected sends are observed).

## Local verification

`--self-test` runs on Linux or Windows without RustDesk: checks actual codec length boundaries (1–4 byte little-endian headers), protobuf varints/wire fields, IPv4/IPv6/NULL-destination trace classification, DNS resolver IPC rejection, UNIX/netlink allowlisting, and unfinished connect recognition. Passing this self-test is not a Linux runtime result.
