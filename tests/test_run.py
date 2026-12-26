import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bramble_attest as ba  # noqa: E402

KEY = bytes(range(32))


class Run(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.home, True)
        keyfile = Path(self.home, "k.pub")
        keyfile.write_text("ssh-ed25519 x\n")
        self.env = {"HOME": self.home, "SSH_AUTH_SOCK": "/tmp/agent", "BRAMBLE_ATTEST_USER": "attest-v",
                    "BRAMBLE_ATTEST_KEY": str(keyfile), "BRAMBLE_ATTEST_TOKEN": "attest.bramble.sh ab"}
        self.ssh_calls, self.submits = [], []
        self.checks = [ba.Check("no request logs", "pass", "", {"a": 1}, {"n": 0})]
        patches = [
            mock.patch.object(ba, "read_pubkey", return_value=KEY),
            mock.patch.object(ba, "agent_has_key", return_value=True),
            mock.patch.object(ba, "agent_sign", return_value=b"\x07" * 64),
            mock.patch.object(ba, "ssh", side_effect=self._ssh),
            mock.patch.object(ba, "run_checks", side_effect=lambda *a: self.checks),
            mock.patch.object(ba, "submit", side_effect=self._submit),
            mock.patch.object(ba, "inclusion_proof", return_value={"leaf_index": 1}),
            mock.patch.object(ba, "versions_now", return_value={}),
            mock.patch.object(ba, "public_log", side_effect=lambda: list(self.public)),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.refuse = False
        self.public = []  # app1's public log, as fetched
        self.append_error = None

    def _ssh(self, cfg, request, stdin=b""):
        self.ssh_calls.append((request, stdin))
        if request == "append":
            if self.append_error:
                raise self.append_error
            self.public.append(stdin.decode().strip())
        return b"{}" if request.startswith("report ") else b"ok\n"

    def _submit(self, log, message, sig, pub, token):
        self.submits.append(message)
        if self.refuse:
            raise ba.SigsumRefused(429, "slow down")

    @staticmethod
    def kind(record):
        return "published" if "published" in record else "pending" if "pending" in record else "?"

    def log(self):
        p = Path(self.home, ".bramble-attest", "log.jsonl")
        return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []

    def test_an_all_good_run_publishes_once_and_returns_0(self):
        self.assertEqual(ba.main([], self.env), 0)
        appends = [c for c in self.ssh_calls if c[0] == "append"]
        self.assertEqual(len(appends), 1)
        line = json.loads(appends[0][1])
        self.assertEqual(set(line), {"result", "key", "signature"})
        self.assertEqual(line["key"], KEY.hex())
        kinds = [self.kind(r) for r in self.log()]
        self.assertEqual(sorted(kinds), ["pending", "published"])

    def test_a_sigsum_refusal_keeps_it_pending_and_appends_nothing(self):
        self.refuse = True
        self.assertEqual(ba.main([], self.env), 0)
        self.assertFalse([c for c in self.ssh_calls if c[0] == "append"])
        self.assertEqual([self.kind(r) for r in self.log()], ["pending"])

    def test_the_next_run_submits_the_older_pending_result_first(self):
        self.refuse = True
        ba.main([], self.env)
        first = self.submits[0]
        self.refuse, self.submits = False, []
        ba.main([], self.env)
        self.assertEqual(self.submits[0], first)
        self.assertEqual(len(self.submits), 2)
        self.assertEqual(len([c for c in self.ssh_calls if c[0] == "append"]), 2)

    def test_a_fail_returns_1_and_is_still_published(self):
        self.checks = [ba.Check("nothing else runs", "fail", "1 container not expected", {}, {})]
        self.assertEqual(ba.main([], self.env), 1)
        self.assertEqual(len([c for c in self.ssh_calls if c[0] == "append"]), 1)

    def test_only_could_not_check_returns_2(self):
        self.checks = [ba.Check("mailbox runs the published code", "could not check", "deploy in progress", {}, {})]
        self.assertEqual(ba.main([], self.env), 2)

    def test_a_missing_token_stops_before_ssh(self):
        env = dict(self.env)
        del env["BRAMBLE_ATTEST_TOKEN"]
        self.assertEqual(ba.main([], env), 3)
        self.assertEqual(self.ssh_calls, [])

    def test_a_key_the_agent_doesnt_hold_stops_before_ssh(self):
        with mock.patch.object(ba, "agent_has_key", return_value=False):
            self.assertEqual(ba.main([], self.env), 3)
        self.assertEqual(self.ssh_calls, [])

    def test_a_changed_host_key_is_a_fail_on_sigsum_that_doesnt_block_the_next_results(self):
        changed = ba.SSHError(255, "@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @\nHost key verification failed.")

        def ssh(cfg, request, stdin=b""):
            self.ssh_calls.append((request, stdin))
            raise changed
        with mock.patch.object(ba, "ssh", side_effect=ssh):
            self.assertEqual(ba.main([], self.env), 1)
        self.assertEqual(len(self.submits), 1)
        (published,) = [r for r in self.log() if "published" in r]
        self.assertIn("host key", published["app1"])
        # app1 is itself again: only the new result is sent, the earlier one isn't stuck in front of it.
        self.submits = []
        self.assertEqual(ba.main([], self.env), 0)
        self.assertEqual(len(self.submits), 1)

    def test_a_line_refused_for_the_host_key_is_sent_again_on_a_later_run(self):
        self.append_error = ba.SSHError(255, "Host key verification failed.")
        ba.main([], self.env)
        self.append_error = None
        self.checks = [ba.Check("no request logs", "fail", "1 log file(s)", {}, {})]
        ba.main([], self.env)
        self.assertEqual(len(self.public), 2)

    def test_a_line_app1_refuses_for_good_is_recorded_and_the_next_one_goes(self):
        self.append_error = ba.SSHError(1, "refused: over 64 KiB")
        ba.main([], self.env)
        self.append_error = None
        self.submits = []
        # Another result: two runs in one second with the same checks make the very same one.
        self.checks = [ba.Check("no request logs", "fail", "1 log file(s)", {}, {})]
        ba.main([], self.env)
        self.assertEqual(len(self.submits), 1)
        self.assertEqual(sorted("app1" in r for r in self.log() if "published" in r), [False, True])

    def test_a_dropped_connection_keeps_the_result_for_the_next_run(self):
        self.append_error = ba.SSHError(255, "Connection closed by 62.83.122.140 port 22")
        ba.main([], self.env)
        self.assertEqual([self.kind(r) for r in self.log()], ["pending"])

    def test_a_result_lost_from_app1s_log_is_sent_again(self):
        ba.main([], self.env)
        self.public = []  # app1 restored from last night's backup
        self.checks = [ba.Check("no request logs", "fail", "1 log file(s)", {}, {})]
        ba.main([], self.env)
        appended = [c[1] for c in self.ssh_calls if c[0] == "append"]
        self.assertEqual(len(appended), 3)
        self.assertEqual(appended[0], appended[2])

    def test_a_report_that_isnt_json_is_a_published_could_not_check(self):
        def ssh(cfg, request, stdin=b""):
            if request.startswith("report "):
                self.ssh_calls.append((request, stdin))
                return b"<html>oops"
            return self._ssh(cfg, request, stdin)
        with mock.patch.object(ba, "ssh", side_effect=ssh):
            self.assertEqual(ba.main([], self.env), 2)
        (append,) = [c for c in self.ssh_calls if c[0] == "append"]
        checks = json.loads(append[1])["result"]["checks"]
        self.assertEqual([(c["name"], c["verdict"]) for c in checks], [("app1 answers", "could not check")])

    def test_the_challenge_is_kept_with_the_report(self):
        ba.main([], self.env)
        (pending,) = [r for r in self.log() if "pending" in r]
        report_call = next(c for c in self.ssh_calls if c[0].startswith("report "))
        self.assertEqual(pending["challenge"], report_call[0].split()[1])


class Wiring(unittest.TestCase):
    def test_running_reads_a_container_from_the_report(self):
        facts = {"containers": [{"name": "mailbox-mailbox-1", "repo_digest": "r", "image_id": "i", "diff": ["A /x"], "volumes": ["/data"]}]}
        self.assertEqual(ba.running(facts, "mailbox"), {"repo_digest": "r", "image_id": "i", "diff": ["A /x"], "volumes": ["/data"]})
        self.assertEqual(ba.running(facts, "relay"), {})


if __name__ == "__main__":
    unittest.main()
