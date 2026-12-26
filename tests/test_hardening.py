import http.server
import json
import sys
import threading
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bramble_attest as ba  # noqa: E402

CFG = ba.Config(user="attest-x", key_path="/k.pub", token="attest.bramble.sh ab")


class Ssh(unittest.TestCase):
    def test_it_ignores_the_volunteers_config_and_forwards_nothing(self):
        with mock.patch.object(ba, "HOST_KEYS", "/clone with space/app1_host_keys"), \
                mock.patch.object(ba.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=b"{}")) as run:
            ba.ssh(CFG, "report " + "ab" * 32)
        args = run.call_args[0][0]
        for flag in ("-a", "-x", "-T"):
            self.assertIn(flag, args)
        self.assertEqual(args[args.index("-F") + 1], "/dev/null")
        for option in ("ClearAllForwardings=yes", "UpdateHostKeys=no", "GlobalKnownHostsFile=/dev/null",
                       'UserKnownHostsFile="/clone with space/app1_host_keys"'):
            self.assertIn(option, args)


class Publishable(unittest.TestCase):
    def test_a_result_always_fits_what_app1_keeps(self):
        huge = ba.Check("no undeclared fields", "fail", "x" * 500, {}, {
            "undeclared": [f"t.c{i}" for i in range(40)], "images": {f"c{i}": "sha256:" + "a" * 64 for i in range(40)},
            "note": "y" * 300, "k" * 100: 1})
        (check,) = ba.result_entry([huge], "e" * 64, "0" * 64, "f" * 40, "2026-12-25T07:00:00Z")["checks"]
        self.assertLessEqual(len(check["reason"]), 300)
        self.assertLessEqual(len(check["public"]["undeclared"]), 32)
        self.assertLessEqual(len(check["public"]["images"]), 32)
        self.assertLessEqual(len(check["public"]["note"]), 200)
        self.assertTrue(all(len(k) <= 64 for k in check["public"]))
        self.assertEqual(check["public"]["undeclared_count"], 40)


class Crashes(unittest.TestCase):
    def test_a_version_answer_of_the_wrong_shape_is_could_not_check(self):
        with mock.patch.object(ba, "_json", return_value=[]), mock.patch.object(ba, "fetch", return_value=b""), \
                mock.patch.object(ba, "served_cert", side_effect=OSError("offline")), \
                mock.patch.object(ba, "privacy_checks", return_value=[]):
            checks = ba.run_checks({}, b"\0" * 32, {}, CFG)
        published = [c for c in checks if c.name.endswith("runs the published code")]
        self.assertEqual({c.verdict for c in published}, {"could not check"})

    def test_any_error_in_a_check_is_could_not_check_not_a_crash(self):
        with mock.patch.object(ba, "served_cert", side_effect=OSError("offline")), \
                mock.patch.object(ba, "_published_code", side_effect=AttributeError("'list' has no 'get'")), \
                mock.patch.object(ba, "privacy_checks", side_effect=TypeError("bad report")):
            checks = ba.run_checks({"containers": 5}, b"\0" * 32, {}, CFG)
        self.assertTrue(checks)
        self.assertEqual({c.verdict for c in checks}, {"could not check"})


class Redirect(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "http://127.0.0.1:9/secret")
        self.end_headers()

    def log_message(self, *a):
        pass


class Fetch(unittest.TestCase):
    def test_a_redirect_is_refused(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=server.handle_request, daemon=True).start()
        with self.assertRaises(urllib.error.HTTPError):
            ba.fetch(f"http://127.0.0.1:{server.server_port}/version")
        server.server_close()


class Image(unittest.TestCase):
    def test_an_image_outside_bramble_shs_registry_fails_before_anything_contacts_it(self):
        version = {"image": "evil.example/mailbox@sha256:" + "2" * 64, "commit": "c" * 40}
        with mock.patch.object(ba, "gh_verify") as gh:
            c = ba.check_published_code("mailbox", version, [], [], {}, "")
        self.assertEqual(c.verdict, "fail")
        gh.assert_not_called()


if __name__ == "__main__":
    unittest.main()
