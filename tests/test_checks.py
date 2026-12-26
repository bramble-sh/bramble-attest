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
        f["log_files"]["/var/log/nginx/access.log"] = {"lines": 0, "addresses": 0, "requests": 0}
        self.assertEqual(verdicts(f)["no request logs"], "fail")

    def test_a_log_file_with_addresses_fails_unless_expected_lists_it(self):
        f = copy.deepcopy(GOOD)
        f["log_files"]["/srv/x/requests.log"] = {"lines": 9, "addresses": 2, "requests": 0}
        self.assertEqual(verdicts(f)["no request logs"], "fail")
        f = copy.deepcopy(GOOD)
        f["log_files"]["/var/log/wtmp"] = {"lines": 3, "addresses": 2, "requests": 0}
        self.assertEqual(verdicts(f)["no request logs"], "pass")

    def test_a_log_driver_that_ships_logs_away_fails(self):
        f = copy.deepcopy(GOOD)
        f["containers"][0]["log_driver"] = "syslog"
        self.assertEqual(verdicts(f)["no request logs"], "fail")
        f = copy.deepcopy(GOOD)
        f["daemon_logging"] = {"log-driver": "gelf"}
        self.assertEqual(verdicts(f)["no request logs"], "fail")

    def test_dockers_own_api_errors_are_allowed_their_routes(self):
        f = copy.deepcopy(GOOD)
        f["log_counts"]["journal"]["docker.service"] = {"lines": 9, "addresses": 0, "requests": 3}
        self.assertEqual(verdicts(f)["no request logs"], "pass")
        f["log_counts"]["journal"]["docker.service"]["addresses"] = 1
        self.assertEqual(verdicts(f)["no request logs"], "fail")

    def test_caddy_access_logging_fails(self):
        f = copy.deepcopy(GOOD)
        f["caddy"]["access_logging"] = True
        self.assertEqual(verdicts(f)["caddy logs no requests"], "fail")

    def test_an_unexpected_container_fails(self):
        f = copy.deepcopy(GOOD)
        f["containers"].append(dict(f["containers"][0], name="tcpdump-1"))
        self.assertEqual(verdicts(f)["nothing else runs"], "fail")

    def test_an_unexpected_host_process_fails_by_name(self):
        f = copy.deepcopy(GOOD)
        f["processes"].append({"exe": "/usr/bin/python3.13", "container": None, "unit": "collector.service"})
        f["processes"].append({"exe": "/usr/bin/bash", "container": None, "unit": "session-12.scope"})
        check = next(c for c in ba.privacy_checks(f, EXPECTED) if c.name == "nothing else runs")
        self.assertEqual(check.verdict, "fail")
        self.assertIn("1 host program", check.reason)
        self.assertIn("collector.service /usr/bin/python3.13", check.evidence["unexpected"])
        self.assertNotIn("session-12.scope /usr/bin/bash", check.evidence["unexpected"])

    def test_a_column_or_table_expected_doesnt_list_fails_by_name(self):
        f = copy.deepcopy(GOOD)
        f["mailbox_columns"]["messages"].append("ip")
        f["mailbox_columns"]["visits"] = ["addr"]
        check = next(c for c in ba.privacy_checks(f, EXPECTED) if c.name == "no undeclared fields")
        self.assertEqual(check.verdict, "fail")
        self.assertIn("messages.ip", check.reason)
        self.assertIn("visits.addr", check.reason)

    def test_no_columns_read_fails(self):
        f = copy.deepcopy(GOOD)
        f["mailbox_columns"] = {}
        self.assertEqual(verdicts(f)["no undeclared fields"], "fail")

    def test_messages_left_past_their_expiry_fail(self):
        f = copy.deepcopy(GOOD)
        f["expired_messages_left"] = 2
        self.assertEqual(verdicts(f)["delivered changes deleted"], "fail")

    def test_a_backup_15_days_old_fails(self):
        f = copy.deepcopy(GOOD)
        f["backup_dates"].append("2026-12-09T09:15:00Z")
        self.assertEqual(verdicts(f)["backups 14 days at most"], "fail")

    def test_a_container_on_another_image_than_expected_pins_fails(self):
        f = copy.deepcopy(GOOD)
        e = copy.deepcopy(EXPECTED)
        e["containers"]["caddy-caddy-1"]["repo_digest"] = "bramble-caddy@sha256:" + "d" * 64
        self.assertEqual(verdicts(f, e)["nothing else runs"], "fail")
        e["containers"]["caddy-caddy-1"]["repo_digest"] = f["containers"][2]["repo_digest"]
        self.assertEqual(verdicts(f, e)["nothing else runs"], "pass")

    def test_a_queue_rule_counts_as_copying(self):
        f = copy.deepcopy(GOOD)
        f["nft_ruleset"]["nftables"].append({"rule": {"expr": [{"queue": {"num": 0}}]}})
        self.assertEqual(verdicts(f)["no packet copying"], "fail")

    def test_a_dup_rule_fails(self):
        f = copy.deepcopy(GOOD)
        f["nft_ruleset"]["nftables"].append({"rule": {"expr": [{"dup": {"addr": "10.0.0.9"}}]}})
        self.assertEqual(verdicts(f)["no packet copying"], "fail")

    def test_what_is_published_never_maps_the_server(self):
        f = copy.deepcopy(GOOD)
        f["processes"].append({"exe": "/usr/bin/python3.13", "container": None, "unit": "collector.service"})
        for c in ba.privacy_checks(f, EXPECTED):
            text = ba.canonical(c.public).decode() + c.reason
            for word in ("processes", "ruleset", "hosts", "kernel", "/usr/sbin/sshd", "mailbox:7400",
                         "collector.service", "/usr/bin/python3.13"):
                self.assertNotIn(word, text, f"{c.name} publishes {word}")


if __name__ == "__main__":
    unittest.main()
