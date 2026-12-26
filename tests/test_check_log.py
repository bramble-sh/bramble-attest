import base64
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bramble_attest as ba  # noqa: E402
import check_log as cl  # noqa: E402

FX = Path(__file__).resolve().parent / "fixtures"


def has_ed25519() -> bool:
    return subprocess.run([ba.OPENSSL, "genpkey", "-algorithm", "ed25519"], capture_output=True).returncode == 0


class Volunteer:
    """A volunteer's key, signing results the way bramble_attest does."""

    def __init__(self, d, name):
        self.name = name
        self.pem = os.path.join(d, f"{name}.pem")
        subprocess.run([ba.OPENSSL, "genpkey", "-algorithm", "ed25519", "-out", self.pem], check=True, capture_output=True)
        der = subprocess.run([ba.OPENSSL, "pkey", "-in", self.pem, "-pubout", "-outform", "DER"], check=True,
                             capture_output=True).stdout
        self.raw = der[-32:]
        blob = b"".join(struct.pack(">I", len(p)) + p for p in (b"ssh-ed25519", self.raw))
        self.listing = {"name": name, "user": f"attest-{name}", "key": "ssh-ed25519 " + base64.b64encode(blob).decode(),
                        "display": name.title()}

    def sign(self, data: bytes) -> bytes:
        m = self.pem + ".msg"
        with open(m, "wb") as f:
            f.write(data)
        return subprocess.run([ba.OPENSSL, "pkeyutl", "-sign", "-rawin", "-inkey", self.pem, "-in", m], check=True,
                              capture_output=True).stdout

    def publish(self, time: str, index: int):
        """An entry for app1's log and its leaf on Sigsum."""
        result = {"time": time, "key": self.raw.hex(), "script_commit": "c", "report_sha256": "0" * 64,
                  "checks": [{"name": "x", "verdict": "pass"}]}
        checksum = ba.leaf_checksum(ba.canonical(result))
        sig = self.sign(ba.LEAF_NAMESPACE + checksum)
        entry = {"result": result, "key": self.raw.hex(), "signature": sig.hex()}
        leaf = {"log": "https://seasalp.glasklar.is", "index": index, "checksum": checksum.hex(),
                "signature": sig.hex(), "key_hash": hashlib.sha256(self.raw).hexdigest()}
        return entry, leaf


@unittest.skipUnless(has_ed25519(), "this openssl has no Ed25519")
class CheckLog(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.alice = Volunteer(self.dir.name, "alice")
        self.volunteers = [self.alice.listing]

    def tearDown(self):
        self.dir.cleanup()

    def test_a_matching_pair_is_no_problem(self):
        entry, leaf = self.alice.publish("2026-12-25T07:00:00Z", 12)
        self.assertEqual(cl.check_log([entry], [leaf], self.volunteers), [])

    def test_a_leaf_with_no_entry_names_the_volunteer_and_where(self):
        entry, leaf = self.alice.publish("2026-12-25T07:00:00Z", 12)
        _, hidden = self.alice.publish("2026-12-26T07:00:00Z", 40)
        problems = cl.check_log([entry], [leaf, hidden], self.volunteers)
        self.assertEqual(len(problems), 1)
        self.assertIn("Alice", problems[0])
        self.assertIn("leaf 40", problems[0])

    def test_an_entry_with_a_bad_signature_is_a_problem(self):
        entry, leaf = self.alice.publish("2026-12-25T07:00:00Z", 12)
        entry["result"]["checks"][0]["verdict"] = "fail"
        problems = cl.check_log([entry], [leaf], self.volunteers)
        self.assertTrue(any("signature" in p for p in problems), problems)

    def test_an_entry_under_a_key_no_volunteer_has_is_a_problem(self):
        stranger = Volunteer(self.dir.name, "stranger")
        entry, leaf = stranger.publish("2026-12-25T07:00:00Z", 12)
        problems = cl.check_log([entry], [leaf], self.volunteers)
        self.assertTrue(any("no volunteer" in p for p in problems), problems)

    def test_entries_out_of_time_order_are_fine(self):
        # A result lost in a restore is sent again after newer ones.
        later, l1 = self.alice.publish("2026-12-26T07:00:00Z", 12)
        earlier, l2 = self.alice.publish("2026-12-25T07:00:00Z", 13)
        self.assertEqual(cl.check_log([later, earlier], [l1, l2], self.volunteers), [])

    def test_an_acknowledged_gap_is_no_problem(self):
        _, hidden = self.alice.publish("2026-12-26T07:00:00Z", 40)
        with unittest.mock.patch.dict(cl.ACKNOWLEDGED, {(hidden["log"], 40): "a test"}):
            self.assertEqual(cl.check_log([], [hidden], self.volunteers), [])

    def test_a_tree_head_cosigned_more_than_a_day_ago_is_refused(self):
        key = dict(ba.SIGSUM_LOGS)["https://seasalp.glasklar.is"]
        head = cl.parse_tree_head((FX / "seasalp-tree-head.txt").read_text())
        newest = max(t for _, t, _ in head["cosignatures"])
        cl.verify_tree_head(key, head, now=newest + 3600)
        with self.assertRaises(cl.LogError):
            cl.verify_tree_head(key, head, now=newest + 2 * 86400)

    def test_a_line_separator_inside_a_line_doesnt_split_it(self):
        entries, problems = cl.read_app1('{"a": "x\u2028y"}\n')
        self.assertEqual((len(entries), problems), (1, []))

    def test_a_retired_volunteers_results_are_still_theirs(self):
        entry, leaf = self.alice.publish("2026-12-25T07:00:00Z", 12)
        retired = [dict(self.alice.listing, retired=True)]
        self.assertEqual(cl.check_log([entry], [leaf], retired), [])

    def test_an_entry_sigsum_never_got_is_a_problem(self):
        entry, _ = self.alice.publish("2026-12-25T07:00:00Z", 12)
        problems = cl.check_log([entry], [], self.volunteers)
        self.assertTrue(any("Sigsum" in p for p in problems), problems)


class Logs(unittest.TestCase):
    def test_merkle_root_of_none_one_and_three(self):
        a, b, c = (hashlib.sha256(x).digest() for x in (b"a", b"b", b"c"))
        h = lambda *p: hashlib.sha256(b"".join(p)).digest()
        self.assertEqual(cl.merkle_root([]), h())
        self.assertEqual(cl.merkle_root([a]), a)
        self.assertEqual(cl.merkle_root([a, b, c]), h(b"\x01", h(b"\x01", a, b), c))

    def test_parse_leaves(self):
        text = "leaf=" + "1" * 64 + " " + "2" * 128 + " " + "3" * 64 + "\n"
        self.assertEqual(cl.parse_leaves(text), [{"checksum": "1" * 64, "signature": "2" * 128, "key_hash": "3" * 64}])

    @unittest.skipUnless(has_ed25519(), "this openssl has no Ed25519")
    def test_a_real_tree_head_verifies_and_a_changed_one_doesnt(self):
        text = (FX / "seasalp-tree-head.txt").read_text()
        key = dict(ba.SIGSUM_LOGS)["https://seasalp.glasklar.is"]
        head = cl.parse_tree_head(text)
        # As it was checked a minute after it was cosigned: the saved head ages, the clock doesn't.
        now = max(time for _, time, _ in head["cosignatures"]) + 60
        cl.verify_tree_head(key, head, now)
        with self.assertRaises(cl.LogError):
            cl.verify_tree_head(key, dict(head, size=head["size"] + 1), now)


if __name__ == "__main__":
    unittest.main()
