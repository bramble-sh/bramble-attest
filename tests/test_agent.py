import base64
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bramble_attest as ba  # noqa: E402

KEY = bytes(range(32))
PUB_LINE = "ssh-ed25519 " + base64.b64encode(ba.ssh_string(b"ssh-ed25519") + ba.ssh_string(KEY)).decode() + " v@x"


class FakeAgent(threading.Thread):
    """Answers one request with `reply`, keeping what it was sent."""

    def __init__(self, path, reply):
        super().__init__(daemon=True)
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(1)
        self.reply, self.got = reply, None

    def run(self):
        conn, _ = self.srv.accept()
        n = struct.unpack(">I", conn.recv(4))[0]
        self.got = b""
        while len(self.got) < n:
            self.got += conn.recv(n - len(self.got))
        conn.sendall(struct.pack(">I", len(self.reply)) + self.reply)
        conn.close()
        self.srv.close()


class Agent(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(dir="/tmp")
        self.sock = os.path.join(self.tmp, "agent.sock")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_read_pubkey_gives_the_raw_ed25519_key(self):
        p = Path(self.tmp, "k.pub")
        p.write_text(PUB_LINE + "\n")
        self.assertEqual(ba.read_pubkey(str(p)), KEY)

    def test_read_pubkey_refuses_another_key_type(self):
        p = Path(self.tmp, "k.pub")
        p.write_text("ssh-rsa " + base64.b64encode(ba.ssh_string(b"ssh-rsa") + ba.ssh_string(b"x")).decode() + "\n")
        with self.assertRaises(KeyError):
            ba.read_pubkey(str(p))

    def test_agent_sign_sends_a_sign_request_and_returns_the_64_bytes(self):
        sig = bytes(range(64))
        a = FakeAgent(self.sock, bytes([14]) + ba.ssh_string(ba.ssh_string(b"ssh-ed25519") + ba.ssh_string(sig)))
        a.start()
        self.assertEqual(ba.agent_sign(b"hello", KEY, self.sock), sig)
        a.join(5)
        self.assertEqual(a.got[0], 13)
        blob = ba.ssh_string(b"ssh-ed25519") + ba.ssh_string(KEY)
        self.assertEqual(a.got[1:], ba.ssh_string(blob) + ba.ssh_string(b"hello") + struct.pack(">I", 0))

    def test_an_agent_that_refuses_raises(self):
        a = FakeAgent(self.sock, bytes([5]))
        a.start()
        with self.assertRaises(ba.AgentError):
            ba.agent_sign(b"hello", KEY, self.sock)

    def test_agent_has_key_reads_the_identities_answer(self):
        blob = ba.ssh_string(b"ssh-ed25519") + ba.ssh_string(KEY)
        a = FakeAgent(self.sock, bytes([12]) + struct.pack(">I", 1) + ba.ssh_string(blob) + ba.ssh_string(b"v@x"))
        a.start()
        self.assertTrue(ba.agent_has_key(KEY, self.sock))
        a.join(5)
        self.assertEqual(a.got, bytes([11]))


@unittest.skipUnless(shutil.which("ssh-agent") and shutil.which("ssh-add"), "no ssh-agent")
class RealAgent(unittest.TestCase):
    def test_a_real_agents_signature_verifies(self):
        probe = subprocess.run([ba.OPENSSL, "genpkey", "-algorithm", "ed25519"], capture_output=True)
        if probe.returncode != 0:
            self.skipTest("this openssl has no Ed25519")
        d = tempfile.mkdtemp(dir="/tmp")
        sock = os.path.join(d, "a.sock")
        agent = subprocess.Popen(["ssh-agent", "-D", "-a", sock], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(d, "k")], check=True)
            for _ in range(50):
                if os.path.exists(sock):
                    break
                threading.Event().wait(0.1)
            subprocess.run(["ssh-add", "-q", os.path.join(d, "k")], env=dict(os.environ, SSH_AUTH_SOCK=sock), check=True)
            pub = ba.read_pubkey(os.path.join(d, "k.pub"))
            self.assertTrue(ba.agent_has_key(pub, sock))
            sig = ba.agent_sign(b"sigsum.org/v1/tree-leaf\x00" + b"x" * 32, pub, sock)
            self.assertTrue(ba.ed25519_verify(pub, b"sigsum.org/v1/tree-leaf\x00" + b"x" * 32, sig))
            self.assertFalse(ba.ed25519_verify(pub, b"something else", sig))
        finally:
            agent.terminate()
            agent.wait(5)
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
