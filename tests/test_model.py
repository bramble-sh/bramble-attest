import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bramble_attest as ba  # noqa: E402


class Model(unittest.TestCase):
    def test_fingerprint_is_stable_across_key_order(self):
        self.assertEqual(ba.fingerprint({"a": 1, "b": [2, 3]}), ba.fingerprint({"b": [2, 3], "a": 1}))
        self.assertRegex(ba.fingerprint({}), r"^[0-9a-f]{64}$")

    def test_canonical_is_compact_sorted_utf8(self):
        self.assertEqual(ba.canonical({"b": 1, "a": "é"}), '{"a":"é","b":1}'.encode("utf-8"))

    def test_a_check_takes_only_the_three_verdicts(self):
        for v in ba.VERDICTS:
            ba.Check("x", v, "", {}, {})
        self.assertEqual(ba.VERDICTS, ("pass", "fail", "could not check"))
        with self.assertRaises(ValueError):
            ba.Check("x", "ok", "", {}, {})

    def test_the_published_entry_has_fingerprints_never_evidence(self):
        checks = [ba.Check("nothing else runs", "pass", "", {"processes": ["/usr/sbin/sshd"]}, {"count": 1})]
        entry = ba.result_entry(checks, "ab" * 32, "cd" * 32, "deadbeef", "2026-12-24T23:00:00Z")
        self.assertEqual(entry["key"], "ab" * 32)
        self.assertEqual(entry["report_sha256"], "cd" * 32)
        self.assertEqual(entry["script_commit"], "deadbeef")
        self.assertEqual(entry["time"], "2026-12-24T23:00:00Z")
        (c,) = entry["checks"]
        self.assertEqual(set(c), {"name", "verdict", "reason", "fingerprint", "public"})
        self.assertEqual(c["fingerprint"], ba.fingerprint({"processes": ["/usr/sbin/sshd"]}))
        self.assertNotIn("/usr/sbin/sshd", ba.canonical(entry).decode())

    def test_config_names_the_first_missing_variable(self):
        with self.assertRaises(ba.ConfigError) as e:
            ba.Config.from_env({"BRAMBLE_ATTEST_USER": "attest-x"})
        self.assertIn("BRAMBLE_ATTEST_KEY", str(e.exception))
        cfg = ba.Config.from_env(
            {"BRAMBLE_ATTEST_USER": "attest-x", "BRAMBLE_ATTEST_KEY": "/k.pub", "BRAMBLE_ATTEST_TOKEN": "bramble.sh ab"}
        )
        self.assertEqual((cfg.user, cfg.key_path, cfg.token), ("attest-x", "/k.pub", "bramble.sh ab"))

    def test_the_token_line_sigsum_token_prints_works_as_given(self):
        env = {"BRAMBLE_ATTEST_USER": "attest-x", "BRAMBLE_ATTEST_KEY": "/k.pub",
               "BRAMBLE_ATTEST_TOKEN": "sigsum-token: attest.bramble.sh ab\n"}
        self.assertEqual(ba.Config.from_env(env).token, "attest.bramble.sh ab")
        env["BRAMBLE_ATTEST_TOKEN"] = "ab"
        with self.assertRaises(ba.ConfigError) as e:
            ba.Config.from_env(env)
        self.assertIn("attest.bramble.sh", str(e.exception))


if __name__ == "__main__":
    unittest.main()
