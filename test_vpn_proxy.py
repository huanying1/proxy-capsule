from contextlib import redirect_stdout
import io
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import vpn_proxy


PROFILE = """client
dev tun
proto udp
remote vpn.example.org 1194
ignore-unknown-option block-outside-dns
setenv opt block-outside-dns
<ca>
PUBLIC_CA
</ca>
<cert>
PUBLIC_CERTIFICATE
</cert>
<key>
PRIVATE_KEY_PLACEHOLDER
</key>
"""


class ProfileTests(unittest.TestCase):
    def sanitize(self, content):
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / "renewed VPN (8).ovpn"
            file.write_text(content, encoding="utf-8-sig")
            return vpn_proxy.sanitize_profile(file)

    def test_certificate_profile_retains_only_allowed_directives(self):
        profile = self.sanitize(PROFILE)
        self.assertIn("remote vpn.example.org 1194\n", profile)
        self.assertIn("remote-cert-tls server\n", profile)
        self.assertIn("<key>\nPRIVATE_KEY_PLACEHOLDER\n</key>", profile)
        self.assertNotIn("block-outside-dns", profile)
        self.assertNotIn("dev tun", profile)

    def test_untrusted_actions_and_file_paths_are_rejected(self):
        for line in ("plugin injected.dll", "up /bin/sh", "config other.ovpn",
                     "management 0.0.0.0 1234", "auth-user-pass passwords.txt", "ca other.crt"):
            with self.subTest(line=line), self.assertRaises(vpn_proxy.SessionError):
                self.sanitize(PROFILE + line + "\n")

    def test_nested_or_unterminated_inline_data_is_rejected(self):
        for replacement in ("<cfg>\n</key>", "PRIVATE_KEY_PLACEHOLDER"):
            with self.subTest(replacement=replacement), self.assertRaises(vpn_proxy.SessionError):
                self.sanitize(PROFILE.replace("PRIVATE_KEY_PLACEHOLDER\n</key>", replacement))

    def test_tunnel_dns_ignores_loopback_and_unrelated_options(self):
        self.assertEqual(vpn_proxy.pushed_dns({
            "foreign_option_1": "dhcp-option DNS 172.31.0.2",
            "foreign_option_2": "dhcp-option DNS 127.0.0.1",
            "foreign_option_3": "dhcp-option DNS 172.31.0.2",
            "foreign_option_4": "dhcp-option DOMAIN localhost",
        }), ["172.31.0.2"])
        self.assertTrue(vpn_proxy.allowed_address("172.31.0.2"))
        self.assertFalse(vpn_proxy.allowed_address("169.254.169.254"))


class ProtocolTests(unittest.TestCase):
    def invoke(self, argv, session):
        output = io.StringIO()
        with (
            patch.object(vpn_proxy.sys, "argv", ["vpn_proxy.py", *argv]),
            patch.object(vpn_proxy.os, "umask"),
            patch.object(vpn_proxy, "run_session", side_effect=session),
            redirect_stdout(output),
        ):
            status = vpn_proxy.main()
        return status, output.getvalue().splitlines()

    def test_json_session_reports_port_and_stop(self):
        def session(_profile, report):
            report("STATUS preparing")
            report("STATUS connecting")
            report("READY 42841 probe-token")
            raise vpn_proxy.Canceled

        status, lines = self.invoke(["--json", "--profile", "synthetic.ovpn"], session)
        self.assertEqual(status, 0)
        self.assertEqual([json.loads(line) for line in lines], [
            {"event": "status", "status": "preparing"},
            {"event": "status", "status": "connecting"},
            {"event": "ready", "port": 42841, "proxyUrl": "socks5://127.0.0.1:42841", "nonce": "probe-token"},
            {"event": "stopped"},
        ])
        status, lines = self.invoke(["--profile", "synthetic.ovpn"], session)
        self.assertEqual(status, 0)
        self.assertEqual(lines, ["STATUS preparing", "STATUS connecting", "READY 42841 probe-token"])

    def test_json_session_error_uses_safe_code(self):
        def session(_profile, _report):
            raise vpn_proxy.SessionError("vpn_auth")

        status, lines = self.invoke(["--json", "--profile", "synthetic.ovpn"], session)
        self.assertEqual(status, 1)
        self.assertEqual([json.loads(line) for line in lines], [{"event": "error", "code": "vpn_auth"}])


class LoopbackTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        path = Path(temp) / "proxy.sock"
        server = self.enterContext(vpn_proxy.TunnelServer(str(path), vpn_proxy.TunnelRequest))
        server.nonce = "0123456789abcdef" * 2
        self.nonce = server.nonce.encode()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.port = self.enterContext(vpn_proxy.forward_service(path))

    def connect(self):
        return socket.create_connection(("127.0.0.1", self.port), timeout=3)

    def test_probe_traverses_forwarder(self):
        with self.connect() as connection:
            connection.sendall(b"VPNP/1 " + self.nonce + b"\n")
            expected = b"OK " + self.nonce + b"\n"
            self.assertEqual(vpn_proxy.receive(connection, len(expected)), expected)

    def test_socks_domain_connect_relays_both_directions(self):
        upstream, remote = socket.socketpair()
        with remote, patch.object(vpn_proxy, "open_destination", return_value=upstream) as dial:
            with self.connect() as browser:
                browser.sendall(b"\x05\x01\x00")
                self.assertEqual(vpn_proxy.receive(browser, 2), b"\x05\x00")
                host = b"portal.company.example"
                browser.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + b"\x01\xbb")
                self.assertEqual(vpn_proxy.receive(browser, 10)[:2], b"\x05\x00")
                dial.assert_called_once_with(host.decode(), 443)
                browser.sendall(b"request")
                self.assertEqual(vpn_proxy.receive(remote, 7), b"request")
                remote.sendall(b"response")
                self.assertEqual(vpn_proxy.receive(browser, 8), b"response")


if __name__ == "__main__":
    unittest.main()
