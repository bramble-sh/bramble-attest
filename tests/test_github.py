import copy
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bramble_attest as ba  # noqa: E402

FX = Path(__file__).resolve().parent / "fixtures"


def load():
    version = json.loads((FX / "version-mailbox.json").read_text())
    deploys = [json.loads(l) for l in (FX / "deploys.jsonl").read_text().splitlines() if l.strip()]
    statements = ba.statements(json.loads((FX / "attestations-mailbox.json").read_text()))
    digest = version["image"].split("@", 1)[1]
    running = {"repo_digest": version["image"], "image_id": digest, "diff": [], "volumes": ["/data"]}
    config = json.loads((FX / "ghcr-mailbox-top.json").read_text())["config"]["digest"]
    return version, deploys, statements, running, config


class PublishedCode(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(ba.shutil, "which", return_value=None)  # no `gh` here
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_passes_on_what_app1_and_github_said_on_2026_12_24(self):
        c = ba.check_published_code("mailbox", *load())
        self.assertEqual(c.verdict, "pass", c.reason)
        self.assertEqual(c.public["digest"], load()[0]["image"].split("@", 1)[1])
        self.assertEqual(c.public["commit"], "99dcac562cf0eba4bf0cc01c065f9c31558bcf42")

    def test_fails_when_the_container_runs_another_image(self):
        version, deploys, statements, running, config = load()
        running = dict(running, repo_digest="ghcr.io/bramble-sh/mailbox@sha256:" + "0" * 64)
        self.assertEqual(ba.check_published_code("mailbox", version, deploys, statements, running, config).verdict, "fail")

    def test_fails_when_the_image_id_isnt_the_attested_digest(self):
        version, deploys, statements, running, config = load()
        running = dict(running, image_id="sha256:" + "1" * 64)
        self.assertEqual(ba.check_published_code("mailbox", version, deploys, statements, running, config).verdict, "fail")

    def test_fails_without_an_attestation_for_that_commit(self):
        version, deploys, statements, running, config = load()
        version = dict(version, commit="f" * 40)
        deploys = [dict(d, commit="f" * 40) if d["service"] == "mailbox" else d for d in deploys]
        self.assertEqual(ba.check_published_code("mailbox", version, deploys, statements, running, config).verdict, "fail")

    def test_an_attested_digest_the_log_doesnt_have_yet_is_a_deploy_in_progress(self):
        version, deploys, statements, running, config = load()
        new = "ghcr.io/bramble-sh/mailbox@sha256:" + "2" * 64
        version = dict(version, image=new)
        running = dict(running, repo_digest=new, image_id="sha256:" + "2" * 64)
        attested = copy.deepcopy(statements[0])
        attested["subject"] = [{"name": "ghcr.io/bramble-sh/mailbox", "digest": {"sha256": "2" * 64}}]
        c = ba.check_published_code("mailbox", version, deploys, statements + [attested], running, config)
        self.assertEqual((c.verdict, c.reason), ("could not check", "deploy in progress"))

    def test_an_image_no_deploy_recorded_and_github_never_attested_fails(self):
        version, deploys, statements, running, config = load()
        new = "ghcr.io/bramble-sh/mailbox@sha256:" + "2" * 64
        version = dict(version, image=new)
        running = dict(running, repo_digest=new, image_id="sha256:" + "2" * 64)
        c = ba.check_published_code("mailbox", version, deploys, statements, running, config)
        self.assertEqual(c.verdict, "fail")

    def test_a_deploy_between_the_two_reads_of_version_is_in_progress(self):
        version, deploys, statements, running, config = load()
        before = dict(version, image="ghcr.io/bramble-sh/mailbox@sha256:" + "4" * 64)
        running = dict(running, repo_digest=before["image"], image_id="sha256:" + "4" * 64)
        c = ba.check_published_code("mailbox", version, deploys, statements, running, config, version_before=before)
        self.assertEqual((c.verdict, c.reason), ("could not check", "deploy in progress"))

    def test_trouble_with_gh_never_changes_the_verdict(self):
        with mock.patch.object(ba, "gh_verify", return_value={"ok": False, "output": "run gh auth login"}):
            c = ba.check_published_code("mailbox", *load())
        self.assertEqual(c.verdict, "pass", c.reason)
        self.assertEqual(c.evidence["gh_attestation_verify"]["output"], "run gh auth login")

    def test_running_an_older_deploy_fails(self):
        version, deploys, statements, running, config = load()
        older = dict(deploys[0], image="ghcr.io/bramble-sh/mailbox@sha256:" + "3" * 64, time="2026-12-23T00:00:00Z")
        deploys = [older] + deploys
        version = dict(version, image=older["image"])
        running = dict(running, repo_digest=older["image"], image_id="sha256:" + "3" * 64)
        self.assertEqual(ba.check_published_code("mailbox", version, deploys, statements, running, config).verdict, "fail")

    def test_a_file_changed_outside_the_volumes_fails(self):
        version, deploys, statements, running, config = load()
        running = dict(running, diff=["C /app", "A /app/extra.js"])
        self.assertEqual(ba.check_published_code("mailbox", version, deploys, statements, running, config).verdict, "fail")
        running = dict(running, diff=["C /data", "A /data/mailbox.db"])
        self.assertEqual(ba.check_published_code("mailbox", version, deploys, statements, running, config).verdict, "pass")

    def test_the_folders_docker_makes_for_mounts_and_an_allowed_file_pass(self):
        version, deploys, statements, running, config = load()
        diff = ["C /run", "A /run/secrets", "A /run/secrets/account_key", "C /usr", "C /usr/sbin", "A /usr/sbin/docker-init"]
        running = dict(running, diff=diff, volumes=["/data", "/run/secrets/account_key"])
        check = lambda allowed: ba.check_published_code("mailbox", version, deploys, statements, running, config, allowed)
        self.assertEqual(check(["/usr/sbin/docker-init"]).verdict, "pass")
        self.assertEqual(check([]).verdict, "fail")
        running = dict(running, diff=diff + ["A /run/collector"])
        self.assertEqual(check(["/usr/sbin/docker-init"]).verdict, "fail")

    def test_another_workflow_isnt_attested(self):
        version, _, statements, _, _ = load()
        st = json.loads(json.dumps(statements[0]))
        st["predicate"]["buildDefinition"]["externalParameters"]["workflow"]["path"] = ".github/workflows/other.yml"
        self.assertFalse(ba.attested(st, version["image"].split("@", 1)[1], version["commit"]))

    def test_config_digest_reads_a_manifest_or_an_index(self):
        manifest = json.loads((FX / "ghcr-mailbox-top.json").read_text())
        self.assertEqual(ba.config_digest(manifest, lambda d: self.fail("no fetch for a manifest")), manifest["config"]["digest"])
        index = {
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {"digest": "sha256:arm", "platform": {"os": "linux", "architecture": "arm64"}},
                {"digest": "sha256:amd", "platform": {"os": "linux", "architecture": "amd64"}},
            ],
        }
        self.assertEqual(ba.config_digest(index, lambda d: {"config": {"digest": "cfg-of-" + d}}), "cfg-of-sha256:amd")


class Deploys(unittest.TestCase):
    def test_newest_deploy_is_the_last_line_for_that_service(self):
        _, deploys, _, _, _ = load()
        self.assertEqual(ba.newest_deploy(deploys, "relay")["service"], "relay")
        self.assertIsNone(ba.newest_deploy(deploys, "billing"))


if __name__ == "__main__":
    unittest.main()
