import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bramble_attest as ba  # noqa: E402


def make_cert(d: Path, name: str, subject: str):
    key, pem, der = d / f"{name}.key", d / f"{name}.pem", d / f"{name}.der"
    ssl = ba.OPENSSL
    subprocess.run([ssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)], check=True)
    subprocess.run([ssl, "req", "-new", "-x509", "-key", str(key), "-out", str(pem), "-days", "2", "-subj", subject],
                   check=True, capture_output=True)
    subprocess.run([ssl, "x509", "-in", str(pem), "-outform", "DER", "-out", str(der)], check=True)
    return key, der.read_bytes()


def sign(key: Path, message: bytes) -> bytes:
    return subprocess.run([ba.OPENSSL, "dgst", "-sha256", "-sign", str(key)], input=message,
                          capture_output=True, check=True).stdout


class SameMachine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        self.key, self.der = make_cert(self.d, "mailbox", "/CN=mailbox.bramble.sh")
        self.challenge = os.urandom(32)

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_challenge_bytes_are_pinned(self):
        self.assertEqual(ba.challenge_message("mailbox.bramble.sh", b"\x01\x02"),
                         b"bramble-attest/v1 challenge\x00mailbox.bramble.sh\x00\x01\x02")

    def test_passes_when_the_server_signs_with_the_served_certificate_key(self):
        sig = sign(self.key, ba.challenge_message("mailbox.bramble.sh", self.challenge))
        c = ba.check_same_machine("mailbox.bramble.sh", self.der, self.der, sig, self.challenge)
        self.assertEqual(c.verdict, "pass", c.reason)
        self.assertRegex(c.public["cert_sha256"], r"^[0-9a-f]{64}$")

    def test_a_signature_over_another_challenge_fails(self):
        sig = sign(self.key, ba.challenge_message("mailbox.bramble.sh", os.urandom(32)))
        self.assertEqual(ba.check_same_machine("mailbox.bramble.sh", self.der, self.der, sig, self.challenge).verdict, "fail")

    def test_a_certificate_other_than_the_served_one_fails(self):
        other_key, other_der = make_cert(self.d, "other", "/CN=mailbox.bramble.sh")
        sig = sign(other_key, ba.challenge_message("mailbox.bramble.sh", self.challenge))
        self.assertEqual(ba.check_same_machine("mailbox.bramble.sh", self.der, other_der, sig, self.challenge).verdict, "fail")

    def test_behind_cloudflares_proxy_it_cant_be_checked(self):
        cf_key, cf_der = make_cert(self.d, "cf", "/O=Cloudflare, Inc./CN=mailbox.bramble.sh")
        c = ba.check_same_machine("mailbox.bramble.sh", cf_der, self.der, b"", self.challenge)
        self.assertEqual((c.verdict, c.reason), ("could not check", "behind the emergency proxy"))

    def test_cloudflares_issuer_is_known_however_openssl_prints_it(self):
        for issuer in ('issuer=C = US, O = "Cloudflare, Inc.", CN = Cloudflare Inc ECC CA-3',  # OpenSSL 3.0
                       "issuer=C=US, O=Cloudflare\\, Inc., CN=Cloudflare Inc ECC CA-3",  # OpenSSL 3.2 on
                       "issuer= /C=US/O=Cloudflare, Inc./CN=Cloudflare Inc ECC CA-3"):  # LibreSSL
            self.assertTrue(ba.behind_cloudflare(issuer), issuer)
        self.assertFalse(ba.behind_cloudflare("issuer=C=US, O=Let's Encrypt, CN=YE2"))
        self.assertFalse(ba.behind_cloudflare('issuer=O = "Not Cloudflare", CN = x'))


if __name__ == "__main__":
    unittest.main()
