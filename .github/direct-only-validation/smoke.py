#!/usr/bin/env python3
"""Private, standard-library runtime smoke for an uninstalled Linux RustDesk --server."""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


class Failure(Exception):
    """Messages are fixed safe strings, never application/OS exception text."""


def result(case, detail="ok", status="PASS"):
    print(f"{status} {case}: {detail}", flush=True)


def frame(payload):
    n = len(payload)
    width = next((w for w in range(1, 5) if n < (1 << (8 * w - 2))), None)
    if width is None:
        raise Failure("IPC frame exceeds supported length")
    return ((n << 2) | (width - 1)).to_bytes(width, "little") + payload


def read_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        block = sock.recv(n - len(data))
        if not block:
            raise Failure("IPC peer closed before a complete reply")
        data.extend(block)
    return bytes(data)


def receive(sock):
    head = read_exact(sock, 1)
    width = (head[0] & 3) + 1
    head += read_exact(sock, width - 1)
    size = int.from_bytes(head, "little") >> 2
    if size > 1024 * 1024:
        raise Failure("IPC reply exceeds smoke-test size limit")
    return json.loads(read_exact(sock, size))


def varint(value):
    if value < 0:
        raise Failure("negative protobuf varint is unsupported")
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def pb_bytes(number, value):
    return varint((number << 3) | 2) + varint(len(value)) + value


def pb_string(number, value):
    return pb_bytes(number, value.encode("utf-8"))


def pb_uint(number, value):
    return varint(number << 3) + varint(value)


def pb_fields(data):
    fields = []
    pos = 0
    while pos < len(data):
        key, pos = read_varint(data, pos)
        number, wire = key >> 3, key & 7
        if number == 0:
            raise Failure("protocol message has an invalid protobuf field")
        if wire == 0:
            value, pos = read_varint(data, pos)
        elif wire == 2:
            length, pos = read_varint(data, pos)
            end = pos + length
            if end > len(data):
                raise Failure("protocol message has a truncated protobuf field")
            value, pos = data[pos:end], end
        elif wire == 1:
            end = pos + 8
            if end > len(data):
                raise Failure("protocol message has a truncated protobuf field")
            value, pos = data[pos:end], end
        elif wire == 5:
            end = pos + 4
            if end > len(data):
                raise Failure("protocol message has a truncated protobuf field")
            value, pos = data[pos:end], end
        else:
            raise Failure("protocol message uses an unsupported protobuf wire type")
        fields.append((number, wire, value))
    return fields


def read_varint(data, pos):
    value = 0
    shift = 0
    while pos < len(data) and shift < 70:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, pos
        shift += 7
    raise Failure("protocol message has a malformed protobuf varint")


def receive_proto(sock):
    head = read_exact(sock, 1)
    width = (head[0] & 3) + 1
    head += read_exact(sock, width - 1)
    size = int.from_bytes(head, "little") >> 2
    if size > 1024 * 1024:
        raise Failure("protocol message exceeds smoke-test size limit")
    return read_exact(sock, size)


def send_proto(sock, message):
    sock.sendall(frame(message))


class IPC:
    def __init__(self, path):
        self.path = str(path)

    def request(self, content):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(3)
            sock.connect(self.path)
            sock.sendall(frame(json.dumps({"t": "Options", "c": content}).encode()))
            answer = receive(sock)
            if not isinstance(answer, dict) or answer.get("t") != "Options":
                raise Failure("IPC did not acknowledge the options request")
            return answer.get("c")

    def options(self):
        value = self.request(None)
        if not isinstance(value, dict):
            raise Failure("IPC options reply has an unexpected shape")
        return value

    def update(self, changes):
        options = self.options()
        for key, value in changes.items():
            if value is None:
                options.pop(key, None)
            else:
                options[key] = value
        if self.request(options) is not None:
            raise Failure("IPC options mutation was not acknowledged")
        current = self.options()
        if any(current.get(k) != v for k, v in changes.items()):
            raise Failure("IPC option readback differs from the requested values")


class AuthenticatedFileSession:
    """Minimal raw-TCP RustDesk protocol client for scoped file-transfer login."""

    def __init__(self, port, password):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=8)
        self.sock.settimeout(8)
        outer = pb_fields(receive_proto(self.sock))
        hashes = [value for number, wire, value in outer if number == 9 and wire == 2]
        if not hashes:
            self.close()
            raise Failure("direct listener did not send the RustDesk password challenge")
        values = pb_fields(hashes[0])
        salt = next((v for n, w, v in values if n == 1 and w == 2), None)
        challenge = next((v for n, w, v in values if n == 2 and w == 2), None)
        if salt is None or challenge is None:
            self.close()
            raise Failure("RustDesk password challenge is incomplete")
        h1 = hashlib.sha256(password.encode() + salt).digest()
        proof = hashlib.sha256(h1 + challenge).digest()
        file_transfer = b""  # Empty dir requests RustDesk's default file-transfer location.
        login = b"".join((
            pb_string(1, f"127.0.0.1:{port}"),
            pb_bytes(2, proof),
            pb_string(4, "direct-only-smoke"),
            pb_string(5, "direct-only smoke"),
            pb_bytes(7, file_transfer),
            pb_string(11, "1.4.0"),
        ))
        send_proto(self.sock, pb_bytes(7, login))
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            message = pb_fields(receive_proto(self.sock))
            responses = [v for n, w, v in message if n == 8 and w == 2]
            for response in responses:
                fields = pb_fields(response)
                if any(n == 2 and w == 2 for n, w, _ in fields):
                    return
                if any(n == 1 and w == 2 for n, w, _ in fields):
                    self.close()
                    raise Failure("RustDesk rejected authenticated file-transfer login")
        self.close()
        raise Failure("authenticated file-transfer login response timed out")

    def ping(self):
        marker = (int(time.time() * 1000) & 0x7FFFFFFF) or 1
        test_delay = pb_uint(1, marker) + pb_uint(2, 1)
        send_proto(self.sock, pb_bytes(5, test_delay))
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            message = pb_fields(receive_proto(self.sock))
            tests = [v for n, w, v in message if n == 5 and w == 2]
            for test in tests:
                fields = pb_fields(test)
                from_client = any(n == 2 and w == 0 and v == 1 for n, w, v in fields)
                times = [v for n, w, v in fields if n == 1 and w == 0]
                if from_client and marker in times:
                    return
        raise Failure("authenticated file-transfer session heartbeat did not round-trip")

    def close(self):
        if getattr(self, "sock", None) is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None


class Sentinel:
    """Only observes loopback TCP accepts / UDP datagrams; never logs payloads."""

    def __enter__(self):
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.bind(("127.0.0.1", 0))
        self.port = self.tcp.getsockname()[1]
        self.tcp.listen(32)
        self.tcp.setblocking(False)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", self.port))
        self.udp.setblocking(False)
        self.count = 0
        self.clients = []
        return self

    def drain(self):
        while True:
            try:
                conn, _ = self.tcp.accept()
                conn.setblocking(False)
                self.clients.append(conn)
                self.count += 1
            except BlockingIOError:
                break
        while True:
            try:
                self.udp.recvfrom(65536)
                self.count += 1
            except BlockingIOError:
                break
        for conn in self.clients[:]:
            try:
                data = conn.recv(65536)
                if data:
                    self.count += 1
                else:
                    self.clients.remove(conn)
                    conn.close()
            except BlockingIOError:
                pass
            except ConnectionError:
                self.clients.remove(conn)
                conn.close()
        return self.count

    def __exit__(self, *_):
        for sock in self.clients + [self.tcp, self.udp]:
            sock.close()


# -f -ttt prefixes each record with TID and wall-clock timestamp. An unfinished
# outbound syscall is still an attempt and is deliberately checked at its start.
TRACE_LINE = re.compile(r"^\s*(?:\d+\s+)?(\d+\.\d+)\s+(.*)$")
CALL = re.compile(r"^(connect|sendto|sendmsg|sendmmsg|send)\(")
STRINGS = re.compile(r'"(?:\\.|[^"\\])*"')
TCP_PEER = re.compile(r"<(?:TCP|TCPv6):\[(.+?)->(.+?)\]>")


def direct_reply(body, direct_ports):
    match = TCP_PEER.search(body)
    if not match:
        return False
    try:
        local, remote = (part.rsplit(":", 1) for part in match.groups())
        addresses = [ipaddress.ip_address(part[0].strip("[]")) for part in (local, remote)]
        return int(local[1]) in direct_ports and all(
            a.is_loopback or (getattr(a, "ipv4_mapped", None) and a.ipv4_mapped.is_loopback)
            for a in addresses
        )
    except ValueError:
        return False


def outbound_kind(body, direct_ports):
    """Return a safe category, never the trace line or peer address."""
    call = CALL.match(body)
    if not call:
        return None
    if call[1] == "connect" and any(
        path in body for path in ("/nscd/socket", "/systemd/resolve/", "/avahi-daemon/socket")
    ):
        return "resolver IPC attempt"
    syntax = STRINGS.sub('""', body)
    if "AF_INET" in syntax:
        return "Internet-family outbound attempt"
    if any(tag in syntax for tag in ("AF_UNIX", "UNIX-", "AF_NETLINK", "NETLINK:")):
        return None
    if call[1] != "connect" and direct_reply(syntax, direct_ports):
        return None
    # Includes sends on connected TCP/UDP sockets with a NULL destination. Unknown
    # descriptors fail closed instead of silently losing a potential DNS/send path.
    return "outbound attempt on an unapproved descriptor"


def trace_records(path):
    if not path.is_file() or path.stat().st_size == 0:
        raise Failure("network trace is missing or empty")
    with path.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            match = TRACE_LINE.match(line)
            if match:
                yield float(match[1]), match[2]


def verify_trace(path, windows, active_windows, ports, sentinel_port, shutdown_at):
    seen = 0
    covered = False
    active_hits = [False] * len(active_windows)
    for timestamp, body in trace_records(path):
        seen += 1
        covered |= body.startswith("socket(")
        if timestamp < shutdown_at and any(
            marker in body for marker in ("--- SIGSEGV", "--- SIGABRT", "--- SIGBUS", "--- SIGILL")
        ):
            raise Failure("a traced process received a fatal signal before cleanup")
        kind = outbound_kind(body, ports)
        if not kind:
            continue
        for name, start, end in windows:
            if start <= timestamp <= end:
                result(name, kind, "FAIL")
                raise Failure("direct-only quiet window contains an outbound attempt")
        for index, (start, end) in enumerate(active_windows):
            if start <= timestamp <= end and (
                f"htons({sentinel_port})" in body or f"127.0.0.1:{sentinel_port}" in body
            ):
                active_hits[index] = True
    if not seen or not covered:
        raise Failure("trace does not contain decoded network syscall coverage")
    if not all(active_hits):
        raise Failure("trace lacks a configured rendezvous attempt in a disabled-mode window")
    for name, _, _ in windows:
        result(name, "no unapproved connect/send syscall in the observed window")
    result("trace-positive-control", "disabled-mode requests observed by trace and loopback sentinel")


def private_file(path, data):
    with path.open("x", encoding="utf-8") as out:
        out.write(data)
    path.chmod(0o600)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def listening(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.25)
        return sock.connect_ex(("127.0.0.1", port)) == 0


class Server:
    def __init__(self, binary, root):
        self.binary = binary
        self.root = root
        self.ipc_dir = Path(f"/tmp/RustDesk-{os.geteuid()}")
        self.process = None
        self.output = None
        self.owns_ipc = False
        self.trace = root / "network.trace"
        self.windows = []
        self.active_windows = []
        self.started_at = 0
        self.shutdown_at = float("inf")
        self.session = None
        self.last_session_ping = 0.0

    def start(self):
        # HOME does not isolate RustDesk's UID-scoped /tmp IPC socket. Refuse a
        # pre-existing namespace; never take over or delete another user's server.
        if os.path.lexists(self.ipc_dir) or os.path.lexists("/tmp/RustDesk-service"):
            raise Failure("RustDesk IPC namespace already exists; use a fresh disposable runner")
        if listening(21118):
            raise Failure("default direct port is already occupied")
        config = self.root / "config" / "rustdesk"
        config.mkdir(parents=True, mode=0o700)
        for name in ("home", "runtime", "cache", "data"):
            (self.root / name).mkdir(mode=0o700)
        password = secrets.token_urlsafe(24)
        salt = secrets.token_urlsafe(24)
        self.password = password
        private_file(config / "RustDesk.toml", f'password = "{password}"\nsalt = "{salt}"\n')
        private_file(config / "RustDesk2.toml", """[options]
'direct-only' = 'Y'
'direct-server' = 'N'
'direct-access-port' = ''
'custom-rendezvous-server' = 'smoke-rendezvous.invalid:21116'
'relay-server' = 'smoke-relay.invalid:21117'
'enable-lan-discovery' = 'N'
'enable-file-transfer' = 'Y'
'approve-mode' = 'password'
'stop-service' = 'N'
""")
        env = os.environ.copy()
        env.update({
            "HOME": str(self.root / "home"),
            "XDG_CONFIG_HOME": str(self.root / "config"),
            "XDG_RUNTIME_DIR": str(self.root / "runtime"),
            "XDG_CACHE_HOME": str(self.root / "cache"),
            "XDG_DATA_HOME": str(self.root / "data"),
            "RUST_LOG": "info",
            "RUST_BACKTRACE": "0",
        })
        # Proxies would defeat the loopback positive control; inherited desktop
        # sessions are deliberately replaced by the supplied Xvfb DISPLAY.
        for key in list(env):
            if key.lower() in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
                env.pop(key)
        self.output = (self.root / "process.log").open("xb")
        self.started_at = time.time()
        self.process = subprocess.Popen(
            ["strace", "-f", "-ttt", "-yy", "-s", "64", "-e", "trace=network",
             "-o", str(self.trace), str(self.binary), "--server"],
            env=env, cwd=self.root, stdin=subprocess.DEVNULL,
            stdout=self.output, stderr=subprocess.STDOUT, start_new_session=True,
        )
        self.owns_ipc = True
        self.ipc = IPC(self.ipc_dir / "ipc")
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            self.alive()
            try:
                options = self.ipc.options()
                if options.get("direct-only") != "Y" or options.get("direct-server") != "N":
                    raise Failure("server did not read the isolated startup configuration")
                return
            except (OSError, ValueError):
                time.sleep(0.1)
        raise Failure("server IPC was not ready before the startup deadline")

    def alive(self):
        if self.process.poll() is not None:
            raise Failure("traced server exited unexpectedly; inspect only the private diagnostics")

    def keep_session_alive(self):
        if self.session is not None and time.monotonic() - self.last_session_ping >= 10:
            self.session.ping()
            self.last_session_ping = time.monotonic()

    def observe(self, duration, callback=None):
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            self.alive()
            self.keep_session_alive()
            if callback:
                callback()
            time.sleep(0.1)

    def wait_listener(self, port, enabled):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            self.alive()
            self.keep_session_alive()
            if listening(port) == enabled:
                return
            time.sleep(0.1)
        raise Failure("direct listener did not reach the requested state")

    def signal_resumes(self, sentinel, option, name):
        sentinel.drain()
        baseline = sentinel.count
        started = time.time()
        self.ipc.update({
            "direct-only": option,
            "custom-rendezvous-server": f"127.0.0.1:{sentinel.port}",
            "relay-server": f"127.0.0.1:{sentinel.port}",
        })
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            self.alive()
            self.keep_session_alive()
            if sentinel.drain() > baseline:
                self.active_windows.append((started, time.time()))
                result(name, "configured loopback rendezvous attempt received")
                return
            time.sleep(0.1)
        raise Failure("disabling direct-only did not produce a configured rendezvous attempt")

    def quiet_again(self, sentinel, duration, name):
        self.ipc.update({"direct-only": "Y"})
        self.observe(1.0, sentinel.drain)
        start = time.time()
        baseline = sentinel.drain()
        self.observe(duration, sentinel.drain)
        if sentinel.count != baseline:
            raise Failure("rendezvous sentinel received traffic after the enable settling window")
        self.windows.append((name, start, time.time()))

    def stop(self):
        self.shutdown_at = time.time()
        if self.session is not None:
            self.session.close()
            self.session = None
        if self.process is not None:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            # --server starts --tray; the whole private process group is ours.
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.process.wait(timeout=5)
        if self.output is not None:
            self.output.close()
        if self.owns_ipc and self.ipc_dir.is_dir() and not self.ipc_dir.is_symlink():
            if self.ipc_dir.stat().st_uid == os.geteuid():
                shutil.rmtree(self.ipc_dir)


def check_panics(root):
    for path in root.rglob("*"):
        if path.is_file() and (path.name == "process.log" or ".log" in path.name):
            with path.open("rb") as stream:
                for line in stream:
                    if any(marker in line.lower() for marker in (
                        b"panicked at", b"fatal runtime error", b"stack overflow"
                    )):
                        raise Failure("private process diagnostics contain a panic/fatal marker")
    result("process-health", "server stayed alive; no panic/fatal marker found")


def run(binary, root, duration):
    server = Server(binary, root)
    custom_port = free_port()
    while custom_port == 21118:
        custom_port = free_port()
    with Sentinel() as sentinel:
        try:
            server.start()
            # An absent port alone is not readiness proof; opening it via the same
            # IPC server below is the positive control for startup/listener tests.
            def assert_disabled():
                if listening(21118):
                    raise Failure("direct-server=N unexpectedly opened the default port")
            server.observe(duration, assert_disabled)
            result("direct-server-disabled", "default port stays closed with direct-only enabled")
            server.ipc.update({"direct-server": "Y"})
            server.wait_listener(21118, True)
            server.observe(duration)
            result("default-direct-port", "TCP connection to port 21118 succeeds")
            server.ipc.update({"direct-access-port": str(custom_port)})
            server.wait_listener(custom_port, True)
            server.wait_listener(21118, False)
            server.observe(duration)
            result("custom-direct-port", "custom TCP listener opens and default listener closes")
            server.windows.append(("cold-and-listener-quiet", server.started_at, time.time()))

            server.session = AuthenticatedFileSession(custom_port, server.password)
            server.last_session_ping = time.monotonic()
            server.session.ping()
            server.last_session_ping = time.monotonic()
            result("authenticated-file-transfer-login", "challenge response accepted; protocol heartbeat round-tripped")

            server.signal_resumes(sentinel, "N", "explicit-off-resumes-signaling")
            server.session.ping()
            server.last_session_ping = time.monotonic()
            if not listening(custom_port):
                raise Failure("direct listener became unreachable with direct-only disabled")
            server.quiet_again(sentinel, duration, "reenabled-signaling-quiet")
            server.session.ping()
            server.last_session_ping = time.monotonic()
            if not listening(custom_port):
                raise Failure("direct listener became unreachable after enabling direct-only")
            result("listener-independent-of-direct-only", "listener accepts in both modes")
            result("authenticated-session-retained", "file-transfer session heartbeat round-tripped through both direct-only states")

            server.signal_resumes(sentinel, None, "absent-option-defaults-off")
            server.session.ping()
            server.last_session_ping = time.monotonic()
            server.quiet_again(sentinel, duration, "second-enable-signaling-quiet")
            server.session.ping()
            server.last_session_ping = time.monotonic()
            quiet_start = time.time()
            server.ipc.update({"direct-server": "N"})
            server.wait_listener(custom_port, False)
            server.observe(duration)
            if listening(custom_port) or listening(21118):
                raise Failure("direct-server=N left a direct listener reachable")
            server.windows.append(("listener-disabled-quiet", quiet_start, time.time()))
            server.session.ping()
            server.last_session_ping = time.monotonic()
            result("direct-server-disable-live", "custom and default ports are closed; existing authenticated session remains responsive")
            server.alive()
        finally:
            server.stop()
        verify_trace(server.trace, server.windows, server.active_windows,
                     {21118, custom_port}, sentinel.port, server.shutdown_at)
        check_panics(root)
    result("runtime-smoke", "all implemented cases passed; quiet windows are bounded observations")


def self_test():
    encoded_proto = pb_bytes(9, pb_string(1, "salt") + pb_string(2, "challenge"))
    parsed_proto = pb_fields(encoded_proto)
    assert len(parsed_proto) == 1 and parsed_proto[0][0:2] == (9, 2)
    challenge_fields = pb_fields(parsed_proto[0][2])
    assert [(n, v) for n, w, v in challenge_fields if w == 2] == [(1, b"salt"), (2, b"challenge")]
    encoded_varints = pb_uint(1, 300) + pb_uint(2, 1)
    assert [(n, v) for n, w, v in pb_fields(encoded_varints) if w == 0] == [(1, 300), (2, 1)]
    for size in (0, 1, 63, 64, 16383, 16384, 4194303, 4194304):
        payload = b"x" * size
        encoded = frame(payload)
        width = (encoded[0] & 3) + 1
        assert (int.from_bytes(encoded[:width], "little") >> 2) == size
        assert encoded[width:] == payload
    quiet = [
        'connect(3<UNIX-STREAM:[1]>, {sa_family=AF_UNIX, sun_path="/tmp/RustDesk-1000/ipc"}, 32) = 0',
        'sendmsg(3<NETLINK:[ROUTE:1]>, {msg_name={sa_family=AF_NETLINK}}, 0) = 32',
        'sendto(3<TCP:[127.0.0.1:21118->127.0.0.1:54321]>, "secret", 6, MSG_NOSIGNAL, NULL, 0) = 6',
        'sendto(3<TCPv6:[[::ffff:127.0.0.1]:21118->[::ffff:127.0.0.1]:54321]>, "secret", 6, 0, NULL, 0) = 6',
        'recvfrom(3<UDP:[127.0.0.1:55]>, "secret", 64, 0, NULL, NULL) = 6',
    ]
    noisy = [
        'connect(3<TCP:[1]>, {sa_family=AF_INET, sin_port=htons(21116), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 EINPROGRESS',
        'sendto(3<UDP:[127.0.0.1:321->127.0.0.53:53]>, "secret", 6, 0, NULL, 0) = 6',
        'sendmsg(3<TCP:[127.0.0.1:321->127.0.0.1:21116]>, {msg_name=NULL}, 0) = 32',
        'sendmmsg(3<UDP:[1]>, [{msg_hdr={msg_name={sa_family=AF_INET6, sin6_port=htons(53)}}}], 1, 0) = 1',
        'connect(3, {sa_family=AF_UNIX, sun_path="/run/systemd/resolve/io.systemd.Resolve"}, 60) = 0',
        'sendto(3, "secret", 6, 0, NULL, 0) = 6',
        'connect(3, {sa_family=AF_INET, sin_port=htons(53)}, 16 <unfinished ...>',
    ]
    assert all(outbound_kind(body, {21118}) is None for body in quiet)
    assert all(outbound_kind(body, {21118}) is not None for body in noisy)
    assert TRACE_LINE.match('123  1797000000.123456 socket(AF_UNIX, SOCK_STREAM, 0) = 3')
    assert TRACE_LINE.match('1797000000.123456 socket(AF_UNIX, SOCK_STREAM, 0) = 3')
    result("self-test", "frame boundaries, protobuf wire fields, and trace classifier passed; no RustDesk runtime was exercised")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/rustdesk"))
    parser.add_argument("--observe-seconds", type=float, default=5.0)
    parser.add_argument("--private-dir", type=Path,
                        help="NEW directory for private diagnostics; retained, never upload publicly")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    try:
        if args.self_test:
            self_test()
            return 0
        if sys.platform != "linux":
            raise Failure("runtime cases require Linux; use --self-test for portable parser checks")
        if args.observe_seconds < 3 or not args.observe_seconds < 3600:
            raise Failure("observation duration must be at least 3 and less than 3600 seconds")
        binary = args.binary.resolve(strict=True)
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise Failure("built RustDesk binary is not executable")
        if str(binary).startswith(("/usr/", "/nix/store/")):
            raise Failure("binary must be an uninstalled build to permit same-user Python IPC")
        if not shutil.which("strace"):
            raise Failure("strace is required")
        if not os.environ.get("DISPLAY"):
            raise Failure("DISPLAY is required; run under xvfb-run -a")
        os.umask(0o077)
        if args.private_dir:
            root = args.private_dir.absolute()
            root.mkdir(mode=0o700)
            run(binary, root, args.observe_seconds)
        else:
            with tempfile.TemporaryDirectory(prefix="rustdesk-direct-smoke-") as directory:
                run(binary, Path(directory), args.observe_seconds)
        return 0
    except Failure as error:
        result("runtime-smoke", str(error), "FAIL")
    except KeyboardInterrupt:
        result("runtime-smoke", "interrupted; private process-group cleanup attempted", "FAIL")
    except (OSError, ValueError, subprocess.SubprocessError, AssertionError):
        result("runtime-smoke", "environment/protocol check failed; no raw diagnostics emitted", "FAIL")
    return 1


if __name__ == "__main__":
    sys.exit(main())
