#!/usr/bin/env python3
"""Run a browser-only OpenVPN SOCKS proxy in a WSL network namespace."""

import argparse
from contextlib import ExitStack, contextmanager, suppress
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time


CACHE_ROOT = Path("/var/lib/company-vpn-browser")
IP = "/usr/sbin/ip"
PACKAGES = ("openvpn", "libpkcs11-helper1t64", "libnl-genl-3-200", "libnl-3-200")
INLINE = {"ca", "cert", "key", "tls-crypt", "tls-crypt-v2", "tls-auth"}
NO_ARGS = {"client", "nobind", "persist-key", "persist-tun", "auth-nocache", "tls-client"}
ONE_ARG = {
    "auth", "cipher", "data-ciphers", "data-ciphers-fallback", "tls-cipher",
    "tls-ciphersuites", "tls-version-min", "tls-version-max", "resolv-retry",
    "connect-timeout", "connect-retry-max", "key-direction", "verb",
}
SAFE_VALUE = re.compile(r"[A-Za-z0-9_.:+,!@%=-]{1,256}\Z", re.ASCII)
TUNNEL_TAG = re.compile(r"<(/?)([a-z0-9-]+)>\Z", re.ASCII)
PROTOCOLS = {"udp", "udp4", "udp6", "tcp", "tcp-client", "tcp4-client", "tcp6-client"}


class SessionError(Exception):
    pass


class Canceled(Exception):
    pass


def emit(message, json_lines=False):
    if json_lines:
        parts = message.split()
        kind = parts[0]
        if kind == "READY":
            port = int(parts[1])
            payload = {"event": "ready", "port": port, "proxyUrl": f"socks5://127.0.0.1:{port}",
                       "nonce": parts[2]}
        elif kind == "STATUS":
            payload = {"event": "status", "status": parts[1]}
        elif kind == "ERROR":
            payload = {"event": "error", "code": parts[1]}
        else:
            payload = {"event": {"PROFILE_OK": "profile-valid", "STOPPED": "stopped"}[kind]}
        message = json.dumps(payload, separators=(",", ":"))
    print(message, flush=True)


def sanitize_profile(path):
    if Path(path).suffix.lower() != ".ovpn":
        raise SessionError("profile_invalid")
    try:
        with open(path, "rb") as profile:
            raw = profile.read(262145)
        if len(raw) > 262144 or b"\0" in raw:
            raise ValueError
        text = raw.decode("utf-8-sig")
    except (OSError, ValueError):
        raise SessionError("profile_invalid") from None

    output = []
    seen_blocks = set()
    seen_options = set()
    block = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if len(line) > 1024:
            raise SessionError("profile_invalid")
        tag = TUNNEL_TAG.fullmatch(line)
        if block:
            if tag:
                if tag.groups() != ("/", block):
                    raise SessionError("profile_invalid")
                block = None
            elif "<" in line or ">" in line:
                raise SessionError("profile_invalid")
            output.append(line)
            continue
        if tag:
            closing, name = tag.groups()
            if closing or name not in INLINE or name in seen_blocks:
                raise SessionError("profile_unsupported")
            seen_blocks.add(name)
            block = name
            output.append(line)
            continue
        if not line or line.startswith(("#", ";")):
            continue
        try:
            name, *values = shlex.split(line, comments=True)
        except ValueError:
            raise SessionError("profile_invalid") from None
        if any(not SAFE_VALUE.fullmatch(value) for value in values):
            raise SessionError("profile_unsupported")
        if name == "remote":
            valid = (
                1 <= len(values) <= 3
                and not values[0].startswith("-")
                and (len(values) == 1 or values[1].isdecimal() and 0 < int(values[1]) < 65536)
                and (len(values) < 3 or values[2] in PROTOCOLS)
            )
        elif name == "dev":
            if values != ["tun"]:
                raise SessionError("profile_unsupported")
            continue
        elif name == "proto":
            valid = len(values) == 1 and values[0] in PROTOCOLS
        elif name == "remote-cert-tls":
            valid = values == ["server"]
        elif name == "explicit-exit-notify":
            valid = not values or (len(values) == 1 and values[0].isdecimal())
        elif name == "connect-retry":
            valid = 1 <= len(values) <= 2 and all(value.isdecimal() for value in values)
        elif name in NO_ARGS:
            valid = not values
        elif name in ONE_ARG:
            valid = len(values) == 1
        elif (name, values) in (
            ("ignore-unknown-option", ["block-outside-dns"]), ("setenv", ["opt", "block-outside-dns"]),
            ("block-outside-dns", []),
        ):
            continue
        else:
            valid = False
        if not valid:
            raise SessionError("profile_unsupported")
        seen_options.add(name)
        if name != "verb":
            output.append(" ".join([name, *values]))

    if block or not {"ca", "cert", "key"} <= seen_blocks or "remote" not in seen_options:
        raise SessionError("profile_invalid")
    if "remote-cert-tls" not in seen_options:
        output.append("remote-cert-tls server")
    if "client" not in seen_options:
        output.append("client")
    return "\n".join(output) + "\n"


def terminate(process):
    if process.poll() is not None:
        return
    with suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=4)
    except subprocess.TimeoutExpired:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()


def run_checked(args, stop, code, timeout=12, cwd=None):
    start = time.monotonic()
    with subprocess.Popen(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        cwd=cwd, start_new_session=True,
    ) as process:
        try:
            while process.poll() is None:
                if stop.wait(.15):
                    raise Canceled()
                if time.monotonic() - start > timeout:
                    raise SessionError(code)
            if process.returncode:
                raise SessionError(code)
        finally:
            terminate(process)


def openvpn_path(stop):
    system = Path("/usr/sbin/openvpn")
    if system.is_file():
        return system, process_environment()
    if not shutil.which("apt-get") or not shutil.which("dpkg-deb"):
        raise SessionError("dependency")

    CACHE_ROOT.mkdir(mode=0o700, exist_ok=True)
    cache = CACHE_ROOT / "openvpn"
    with (CACHE_ROOT / "install.lock").open("a") as lock:
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if stop.wait(.2):
                    raise Canceled()
        if not (cache / "usr/sbin/openvpn").is_file():
            with tempfile.TemporaryDirectory(prefix="packages-", dir=CACHE_ROOT) as staging:
                run_checked(
                    ["apt-get", "-qq", "-o", "Acquire::Retries=0", "-o", "Acquire::http::Timeout=15",
                     "download", *PACKAGES], stop, "dependency", timeout=75, cwd=staging,
                )
                destination = Path(staging) / "bin"
                for package in Path(staging).glob("*.deb"):
                    run_checked(["dpkg-deb", "-x", str(package), str(destination)], stop, "dependency")
                if not (destination / "usr/sbin/openvpn").is_file():
                    raise SessionError("dependency")
                destination.rename(cache)
    env = process_environment()
    env["LD_LIBRARY_PATH"] = ":".join(str(path) for path in (cache / "usr/lib").glob("*-linux-gnu"))
    return cache / "usr/sbin/openvpn", env


def ip(*args, check=True):
    return subprocess.run([IP, *args], check=check, timeout=6,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def pushed_dns(options):
    addresses = []
    for key, value in options.items():
        if not key.startswith("foreign_option_"):
            continue
        fields = value.split()
        if len(fields) == 3 and fields[:2] == ["dhcp-option", "DNS"]:
            with suppress(ValueError):
                address = ipaddress.IPv4Address(fields[2])
                if not address.is_unspecified and not address.is_loopback:
                    addresses.append(str(address))
    return list(dict.fromkeys(addresses))[:3]


def configure_tunnel(namespace, device):
    address = ipaddress.IPv4Address(os.environ["ifconfig_local"])
    if ip("-n", namespace, "link", "show", "dev", device, check=False):
        ip("link", "set", "dev", device, "netns", namespace)
    ip("-n", namespace, "addr", "flush", "dev", device, "scope", "global")
    ip("-n", namespace, "addr", "replace", f"{address}/32", "dev", device)
    ip("-n", namespace, "link", "set", "dev", device, "up")
    ip("-n", namespace, "route", "replace", "default", "dev", device)
    dns = pushed_dns(os.environ) or ["1.1.1.1", "9.9.9.9"]
    conf = Path("/etc/netns") / namespace / "resolv.conf"
    conf.write_text("options timeout:3 attempts:2\n" + "".join(f"nameserver {host}\n" for host in dns))


def receive(stream, count):
    result = bytearray()
    while len(result) < count:
        chunk = stream.recv(count - len(result))
        if not chunk:
            raise EOFError
        result.extend(chunk)
    return bytes(result)


def relay(first, second):
    streams = {first: second, second: first}
    while streams:
        ready, _, _ = select.select(list(streams), [], [], 300)
        if not ready:
            return
        for source in ready:
            target = streams[source]
            data = source.recv(65536)
            if data:
                target.sendall(data)
            else:
                with suppress(OSError):
                    target.shutdown(socket.SHUT_WR)
                del streams[source]


def allowed_address(value):
    address = ipaddress.IPv4Address(value)
    return not any((address.is_loopback, address.is_link_local, address.is_multicast,
                    address.is_reserved, address.packed[0] == 0))


def open_destination(host, port):
    if not port:
        raise OSError
    candidates = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    for address in dict.fromkeys(item[4] for item in candidates):
        if not allowed_address(address[0]):
            continue
        connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        connection.settimeout(8)
        try:
            connection.connect(address)
        except OSError:
            connection.close()
        else:
            return connection
    raise OSError


def socks_reply(stream, code):
    stream.sendall(bytes((5, code, 0, 1)) + b"\0" * 6)


class TunnelRequest(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        stream.settimeout(15)
        try:
            start = receive(stream, 1)
            if start == b"V":
                expected = f"VPNP/1 {self.server.nonce}\n".encode("ascii")
                if start + receive(stream, len(expected) - 1) == expected:
                    stream.sendall(f"OK {self.server.nonce}\n".encode("ascii"))
                return
            if start != b"\x05":
                return
            if 0 not in receive(stream, receive(stream, 1)[0]):
                stream.sendall(b"\x05\xff")
                return
            stream.sendall(b"\x05\x00")
            version, command, reserved, address_type = receive(stream, 4)
            if version != 5 or command != 1 or reserved:
                socks_reply(stream, 7)
                return
            if address_type == 1:
                host = str(ipaddress.IPv4Address(receive(stream, 4)))
            elif address_type == 3:
                host = receive(stream, receive(stream, 1)[0]).decode("ascii")
                if not host:
                    socks_reply(stream, 4)
                    return
            else:
                socks_reply(stream, 8)
                return
            port = int.from_bytes(receive(stream, 2), "big")
            try:
                target = open_destination(host, port)
            except OSError:
                socks_reply(stream, 4)
                return
            with target:
                socks_reply(stream, 0)
                stream.settimeout(30)
                target.settimeout(30)
                relay(stream, target)
        except (EOFError, OSError, UnicodeError):
            return


class ForwardRequest(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as target:
            try:
                target.settimeout(30)
                target.connect(self.server.socket_path)
                self.request.settimeout(30)
                relay(self.request, target)
            except OSError:
                return


class TunnelServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 64


class ForwardServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 64


def process_environment():
    env = os.environ.copy()
    for name in ("OPENVPN_PLUGIN", "LD_PRELOAD", "LD_LIBRARY_PATH"):
        env.pop(name, None)
    return env


def monitor_input(stop):
    buffer = b""
    while not stop.is_set():
        if not select.select([sys.stdin], [], [], .5)[0]:
            continue
        chunk = os.read(sys.stdin.fileno(), 4096)
        if not chunk:
            stop.set()
            return
        buffer += chunk
        *lines, buffer = buffer.split(b"\n")
        if any(line.strip() == b"stop" for line in lines):
            stop.set()
            return
        if len(buffer) > 4096:
            buffer = b""


def require_ready(stop, process, log_path, config_path):
    deadline = time.monotonic() + 45
    while not stop.wait(.2):
        try:
            log = log_path.read_text(errors="replace")
        except OSError:
            log = ""
        if "AUTH_FAILED" in log or "VERIFY ERROR" in log or "private key password" in log.lower():
            raise SessionError("vpn_auth")
        if process.poll() is not None:
            raise SessionError("vpn_failed")
        if config_path.is_file() and "Initialization Sequence Completed" in log:
            return
        if time.monotonic() > deadline:
            raise SessionError("vpn_timeout")
    raise Canceled()


@contextmanager
def forward_service(socket_path):
    with ForwardServer(("127.0.0.1", 0), ForwardRequest) as server:
        server.socket_path = str(socket_path)
        serving = threading.Thread(target=server.serve_forever, daemon=True)
        serving.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            serving.join()


def run_session(profile, report=emit):
    sanitized = sanitize_profile(profile)
    if os.geteuid() != 0 or not Path(IP).is_file() or not Path("/dev/net/tun").exists():
        raise SessionError("dependency")

    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    threading.Thread(target=monitor_input, args=(stop,), daemon=True).start()
    report("STATUS preparing")
    program, env = openvpn_path(stop)
    if stop.is_set():
        raise Canceled()

    namespace = "cvb" + secrets.token_hex(4)
    device = "tun" + namespace[3:]
    nonce = secrets.token_hex(16)
    source = Path(__file__).resolve()
    with tempfile.TemporaryDirectory(prefix="company-vpn-", dir="/run") as directory, ExitStack() as stack:
        workdir = Path(directory)
        dns_dir = Path("/etc/netns") / namespace
        config = workdir / "profile.ovpn"
        config.write_text(sanitized, encoding="utf-8")
        socket_path = workdir / "vpn.sock"
        log_path = workdir / "openvpn.log"
        hook = workdir / "tunnel-up"
        hook_args = [sys.executable, str(source), "--tunnel-up", namespace, device]
        hook.write_text("#!/bin/sh\nexec " + shlex.join(hook_args) + "\n", encoding="utf-8")
        hook.chmod(0o700)
        ip("netns", "add", namespace)
        stack.callback(ip, "netns", "delete", namespace, check=False)
        dns_dir.mkdir(mode=0o700, parents=True)
        stack.callback(shutil.rmtree, dns_dir, ignore_errors=True)
        ip("-n", namespace, "link", "set", "lo", "up")
        report("STATUS connecting")
        openvpn = subprocess.Popen(
            [str(program), "--config", str(config), "--dev", device, "--route-noexec",
             "--ifconfig-noexec", "--script-security", "2", "--up", str(hook),
             "--up-restart", "--auth-retry", "none", "--verb", "3", "--log", str(log_path)],
            env=env, start_new_session=True, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        stack.callback(terminate, openvpn)
        require_ready(stop, openvpn, log_path, dns_dir / "resolv.conf")
        tunnel = subprocess.Popen(
            [IP, "netns", "exec", namespace, sys.executable, str(source), "--serve-socket",
             str(socket_path), nonce], env=process_environment(), start_new_session=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        stack.callback(terminate, tunnel)
        deadline = time.monotonic() + 5
        while not socket_path.exists():
            if stop.wait(.1):
                raise Canceled()
            if tunnel.poll() is not None or time.monotonic() > deadline:
                raise SessionError("startup")
        with forward_service(socket_path) as port:
            report(f"READY {port} {nonce}")
            while not stop.wait(.3):
                if openvpn.poll() is not None or tunnel.poll() is not None:
                    raise SessionError("vpn_disconnected")


def main():
    parser = argparse.ArgumentParser()
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--profile")
    action.add_argument("--check-profile")
    action.add_argument("--tunnel-up", nargs=2, help=argparse.SUPPRESS)
    action.add_argument("--serve-socket", nargs=2, help=argparse.SUPPRESS)
    parser.add_argument("--json", dest="json_lines", action="store_true", help="emit JSON lines")
    args = parser.parse_args()

    def report(message):
        emit(message, args.json_lines)

    os.umask(0o077)
    try:
        if args.tunnel_up:
            configure_tunnel(*args.tunnel_up)
        elif args.serve_socket:
            sock, nonce = args.serve_socket
            with TunnelServer(sock, TunnelRequest) as server:
                server.nonce = nonce
                server.serve_forever()
        elif args.check_profile:
            sanitize_profile(args.check_profile)
            report("PROFILE_OK")
        else:
            run_session(args.profile, report)
    except Canceled:
        pass
    except SessionError as error:
        report(f"ERROR {error}")
        return 1
    except (KeyError, OSError, ValueError, subprocess.SubprocessError):
        report("ERROR startup")
        return 1
    if args.profile and args.json_lines:
        report("STOPPED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
