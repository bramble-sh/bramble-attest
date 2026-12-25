import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bramble_attest as ba  # noqa: E402

FX = Path(__file__).resolve().parent / "fixtures"
GOOD = json.loads((FX / "facts-good.json").read_text())
EXPECTED = json.loads((FX / "expected-good.json").read_text())


def verdicts(facts, expected=EXPECTED):
    return {c.name: c.verdict for c in ba.privacy_checks(facts, expected)}


class PrivacyChecks(unittest.TestCase):
    def test_a_good_report_passes_every_check(self):
        v = verdicts(GOOD)
        self.assertEqual(set(v), {"nothing else runs", "no request logs", "caddy logs no requests",
                                  "no undeclared fields", "delivered changes deleted",
                                  "backups 14 days at most", "no packet copying"})
        self.assertEqual(set(v.values()), {"pass"}, v)

    def test_one_address_in_a_container_log_fails(self):
        f = copy.deepcopy(GOOD)
        f["log_counts"]["containers"]["relay-relay-1"]["addresses"] = 1
        self.assertEqual(verdicts(f)["no request logs"], "fail")

    def test_addresses_in_a_journal_unit_that_isnt_ssh_fail(self):
        f = copy.deepcopy(GOOD)
        f["log_counts"]["journal"]["cron.service"]["addresses"] = 2
        self.assertEqual(verdicts(f)["no request logs"], "fail")

    def test_an_access_log_file_fails(self):
        f = copy.deepcopy(GOOD)
        f["access_logs"] = ["/var/log/nginx/access.log"]
        self.assertEqual(verdicts(f)["no request logs"], "fail")

    def test_caddy_access_logging_fails(self):
        f = copy.deepcopy(GOOD)
        f["caddy"]["access_logging"] = True
        self.assertEqual(verdicts(f)["caddy logs no requests"], "fail")

    def test_an_unexpected_container_fails(self):
        f = copy.deepcopy(GOOD)
        f["containers"].append(dict(f["containers"][0], name="tcpdump-1"))
        self.assertEqual(verdicts(f)["nothing else runs"], "fail")

    def test_an_unexpected_host_process_fails(self):
        f = copy.deepcopy(GOOD)
        f["processes"].append({"exe": "/usr/bin/tcpdump", "container": None})
        self.assertEqual(verdicts(f)["nothing else runs"], "fail")

    def test_a_schema_not_in_expected_fails(self):
        f = copy.deepcopy(GOOD)
        f["mailbox_schema_sha256"] = "0" * 64
        self.assertEqual(verdicts(f)["no undeclared fields"], "fail")

    def test_a_sweep_that_didnt_run_fails(self):
        f = copy.deepcopy(GOOD)
        f["sweep_ran_today"] = False
        self.assertEqual(verdicts(f)["delivered changes deleted"], "fail")

    def test_a_backup_15_days_old_fails(self):
        f = copy.deepcopy(GOOD)
        f["backup_dates"].append("2026-12-09T09:15:00Z")
        self.assertEqual(verdicts(f)["backups 14 days at most"], "fail")

    def test_a_dup_rule_fails(self):
        f = copy.deepcopy(GOOD)
        f["nft_ruleset"]["nftables"].append({"rule": {"expr": [{"dup": {"addr": "10.0.0.9"}}]}})
        self.assertEqual(verdicts(f)["no packet copying"], "fail")

    def test_what_is_published_never_maps_the_server(self):
        for c in ba.privacy_checks(GOOD, EXPECTED):
            text = ba.canonical(c.public).decode()
            for word in ("processes", "ruleset", "hosts", "kernel", "/usr/sbin/sshd", "mailbox:7400"):
                self.assertNotIn(word, text, f"{c.name} publishes {word}")


if __name__ == "__main__":
    unittest.main()
