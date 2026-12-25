import hashlib
import http.server
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bramble_attest as ba  # noqa: E402


class FakeLog:
    """A Sigsum log on localhost answering a scripted list of (status, body) per path prefix."""

    def __init__(self, script):
        self.script, self.requests = script, []
        log = self

        class H(http.server.BaseHTTPRequestHandler):
            def _answer(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n).decode() if n else ""
                log.requests.append((self.command, self.path, dict(self.headers), body))
                for prefix, answers in log.script.items():
                    if self.path.startswith(prefix):
                        status, text = answers.pop(0) if len(answers) > 1 else answers[0]
                        break
                else:
                    status, text = 404, ""
                self.send_response(status)
                self.end_headers()
                self.wfile.write(text.encode())

            do_GET = do_POST = _answer

            def log_message(self, *a):
                pass

        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self):
        self.httpd.shutdown()


class Sigsum(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(ba.time, "sleep", lambda s: None)
        p.start()
        self.addCleanup(p.stop)

    def test_the_hashes_and_the_signed_bytes_are_sigsums(self):
        r = b'{"a":1}'
        self.assertEqual(ba.leaf_message(r), hashlib.sha256(r).digest())
        self.assertEqual(ba.leaf_checksum(r), hashlib.sha256(hashlib.sha256(r).digest()).digest())
        self.assertEqual(ba.signed_data(r), b"sigsum.org/v1/tree-leaf\x00" + ba.leaf_checksum(r))
        self.assertEqual(len(ba.signed_data(r)), 56)

    def test_the_leaf_hash_is_rfc6962_over_checksum_signature_key_hash(self):
        c, s, k = b"c" * 32, b"s" * 64, b"k" * 32
        self.assertEqual(ba.leaf_hash(c, s, k), hashlib.sha256(b"\x00" + c + s + hashlib.sha256(k).digest()).digest())

    def test_add_leaf_sends_the_exact_body_and_token(self):
        log = FakeLog({"/add-leaf": [(200, "")]})
        self.addCleanup(log.close)
        ba.submit(log.url, b"\x01" * 32, b"\x02" * 64, b"\x03" * 32, "attest.bramble.sh " + "ab" * 32)
        (method, path, headers, body), = log.requests
        self.assertEqual((method, path), ("POST", "/add-leaf"))
        self.assertEqual(body, f"message={'01' * 32}\nsignature={'02' * 64}\npublic_key={'03' * 32}\n")
        self.assertEqual(headers["Sigsum-Token"], "attest.bramble.sh " + "ab" * 32)

    def test_a_202_is_resent_until_200(self):
        log = FakeLog({"/add-leaf": [(202, ""), (202, ""), (200, "")]})
        self.addCleanup(log.close)
        ba.submit(log.url, b"\x01" * 32, b"\x02" * 64, b"\x03" * 32, "t")
        self.assertEqual(len(log.requests), 3)

    def test_a_429_is_refused(self):
        log = FakeLog({"/add-leaf": [(429, "rate limited")]})
        self.addCleanup(log.close)
        with self.assertRaises(ba.SigsumRefused) as e:
            ba.submit(log.url, b"\x01" * 32, b"\x02" * 64, b"\x03" * 32, "t")
        self.assertEqual(e.exception.status, 429)

    def test_inclusion_proof_waits_for_the_leaf(self):
        log = FakeLog({
            "/get-tree-head": [(200, f"size=5\nroot_hash={'aa' * 32}\nsignature={'bb' * 64}\n")],
            "/get-inclusion-proof/": [(404, ""), (200, f"leaf_index=4\nnode_hash={'cc' * 32}\nnode_hash={'dd' * 32}\n")],
        })
        self.addCleanup(log.close)
        proof = ba.inclusion_proof(log.url, b"\xee" * 32, timeout_s=30)
        self.assertEqual(proof["leaf_index"], 4)
        self.assertEqual(proof["node_hash"], ["cc" * 32, "dd" * 32])
        self.assertEqual(proof["size"], 5)
        self.assertIn(f"/get-inclusion-proof/5/{'ee' * 32}", [r[1] for r in log.requests])


if __name__ == "__main__":
    unittest.main()
