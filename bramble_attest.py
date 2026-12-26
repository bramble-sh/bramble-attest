#!/usr/bin/env python3
"""Check Bramble's server against its privacy page, as a volunteer, and publish the result.

    python3 bramble_attest.py

Reads a fixed report of facts from app1 over your own SSH user, checks it here against GitHub and
against each privacy promise, signs the result with your SSH key, and records it in Sigsum, in
app1's public log and in ~/.bramble-attest/log.jsonl. See README.md and checks.md.

Python 3.9+, standard library only; uses the `ssh` and `openssl` commands.
"""

import base64
import datetime
import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import sys
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

VERDICTS = ("pass", "fail", "could not check")


class ConfigError(Exception):
    pass


def canonical(obj) -> bytes:
    """The one byte form of a JSON value that's hashed and signed."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def fingerprint(evidence: dict) -> str:
    return hashlib.sha256(canonical(evidence)).hexdigest()


@dataclass
class Check:
    name: str
    verdict: str
    reason: str
    evidence: dict = field(default_factory=dict)
    public: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.verdict not in VERDICTS:
            raise ValueError(f"{self.name}: verdict {self.verdict!r} is none of {VERDICTS}")


def _fit(public: dict) -> dict:
    """The public facts within what app1's appender keeps: short keys and strings, at most 32 in a
    list or map (with how many there were), at most 16 facts."""
    out = {}
    for k, v in list(public.items())[:12]:
        k = str(k)[:64]
        if isinstance(v, str):
            v = v[:200]
        elif isinstance(v, list):
            if len(v) > 32:
                out[f"{k}_count"[:64]] = len(v)
            v = [x[:200] if isinstance(x, str) else x for x in v[:32]]
        elif isinstance(v, dict):
            if len(v) > 32:
                out[f"{k}_count"[:64]] = len(v)
            v = {str(a)[:64]: (b[:200] if isinstance(b, str) else b) for a, b in sorted(v.items())[:32]}
        out[k] = v
    return dict(list(out.items())[:16])


def result_entry(checks, key_hex: str, report_sha: str, script_commit: str, now: str) -> dict:
    """What's published: each check's verdict and a fingerprint of its facts, never the facts."""
    return {
        "time": now,
        "key": key_hex,
        "script_commit": script_commit,
        "report_sha256": report_sha,
        "checks": [
            {
                "name": c.name,
                "verdict": c.verdict,
                "reason": c.reason if len(c.reason) <= 300 else c.reason[:297] + "...",
                "fingerprint": fingerprint(c.evidence),
                "public": _fit(c.public),
            }
            for c in checks
        ],
    }


@dataclass
class Config:
    user: str
    key_path: str
    token: str

    @classmethod
    def from_env(cls, env) -> "Config":
        names = ("BRAMBLE_ATTEST_USER", "BRAMBLE_ATTEST_KEY", "BRAMBLE_ATTEST_TOKEN")
        for name in names:
            if not env.get(name, "").strip():
                raise ConfigError(f"{name} isn't set (see README.md)")
        user, key_path, token = (env[n].strip() for n in names)
        # As `sigsum-token create -d` prints it ("sigsum-token: <domain> <hex>"), or just what follows.
        if token.lower().startswith("sigsum-token:"):
            token = token.split(":", 1)[1].strip()
        parts = token.split()
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-fA-F]+", parts[1]):
            raise ConfigError('BRAMBLE_ATTEST_TOKEN should read "attest.bramble.sh <hex>", as it was given to you')
        return cls(user, key_path, " ".join(parts))


# --- What app1 says it runs, against GitHub ---------------------------------------------------

REPO = "bramble-sh/bramble"
DEPLOY_WORKFLOW = ".github/workflows/server-deploy.yml"
MAIN = "refs/heads/main"


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):  # an answer can't send this machine anywhere else
        return None


_OPENER = urllib.request.build_opener(_NoRedirects)


def fetch(url: str, headers=None) -> bytes:
    """Every network read but SSH and Sigsum's goes through here. A redirect is refused."""
    req = urllib.request.Request(url, headers={"User-Agent": "bramble-attest", **(headers or {})})
    with _OPENER.open(req, timeout=30) as r:
        return r.read()


def digest_of(image: str) -> str:
    """ghcr.io/bramble-sh/mailbox@sha256:<hex> -> sha256:<hex>"""
    return image.split("@", 1)[1] if "@" in image else ""


def newest_deploy(lines, service: str):
    mine = [d for d in lines if d.get("service") == service]
    return mine[-1] if mine else None


def statements(api_answer: dict) -> list:
    """The in-toto statements in GitHub's attestations API answer."""
    out = []
    for a in api_answer.get("attestations", []):
        env = a.get("bundle", {}).get("dsseEnvelope", {})
        if env.get("payloadType") == "application/vnd.in-toto+json":
            out.append(json.loads(base64.b64decode(env["payload"])))
    return out


def attested(statement: dict, digest: str, commit: str) -> bool:
    """Built by server-deploy.yml on main, from that commit, into that digest."""
    algo, _, hexd = digest.partition(":")
    if not any(s.get("digest", {}).get(algo) == hexd for s in statement.get("subject", [])):
        return False
    build = statement.get("predicate", {}).get("buildDefinition", {})
    wf = build.get("externalParameters", {}).get("workflow", {})
    if (wf.get("repository"), wf.get("path"), wf.get("ref")) != (f"https://github.com/{REPO}", DEPLOY_WORKFLOW, MAIN):
        return False
    return any(d.get("digest", {}).get("gitCommit") == commit for d in build.get("resolvedDependencies", []))


def config_digest(manifest: dict, fetch_manifest) -> str:
    """The image config's digest: from the manifest, or from an index's linux/amd64 manifest."""
    if "manifests" in manifest:
        for m in manifest["manifests"]:
            p = m.get("platform", {})
            if (p.get("os"), p.get("architecture")) == ("linux", "amd64"):
                return fetch_manifest(m["digest"])["config"]["digest"]
        return ""
    return manifest.get("config", {}).get("digest", "")


def gh_verify(image: str):
    """GitHub's own verification, when `gh` is installed; None when it isn't."""
    if not shutil.which("gh"):
        return None
    p = subprocess.run(
        ["gh", "attestation", "verify", f"oci://{image}", "-R", REPO,
         "--signer-workflow", f"{REPO}/{DEPLOY_WORKFLOW}"],
        capture_output=True, text=True, timeout=120,
    )
    return {"ok": p.returncode == 0, "output": (p.stdout + p.stderr)[-2000:]}


def check_published_code(service, version, deploys, statements_, running, config, allowed_diff=(),
                         version_before=None) -> Check:
    """The container serving `service` runs the newest attested deploy, unchanged. `version_before`
    is /version as read before app1's report: a change between the two reads is a deploy landing."""
    name = f"{service} runs the published code"
    digest = digest_of(version.get("image", ""))
    evidence = {"version": version, "running": running, "config_digest": config}
    public = {"digest": digest, "commit": version.get("commit", ""), "config_digest": config}
    newest = newest_deploy(deploys, service)

    def verdict(v, reason=""):
        return Check(name, v, reason, evidence, public)

    # Nothing is fetched or verified for an image anywhere else.
    if not re.fullmatch(rf"ghcr\.io/bramble-sh/{service}@sha256:[0-9a-f]{{64}}", str(version.get("image", ""))):
        return verdict("fail", "/version names an image outside bramble-sh's registry")
    if not digest:
        return verdict("fail", "/version names no image by digest")
    if version_before is not None and digest_of(version_before.get("image", "")) != digest:
        return verdict("could not check", "deploy in progress")
    if newest is None:
        return verdict("fail", f"the deploys log has no deploy of {service}")
    if digest != digest_of(newest["image"]):
        if any(digest == digest_of(d.get("image", "")) for d in deploys if d.get("service") == service):
            return verdict("fail", "it runs an older deploy, not the newest")
        # server-deploy.yml attests an image before it deploys it, and logs it after.
        if any(attested(st, digest, version.get("commit", "")) for st in statements_):
            return verdict("could not check", "deploy in progress")
        return verdict("fail", "it runs an image no deploy recorded and GitHub didn't attest")
    if newest.get("commit") != version.get("commit"):
        return verdict("fail", "/version's commit isn't the deploy's")
    if digest_of(running.get("repo_digest", "")) != digest:
        return verdict("fail", "the running container's image isn't the one /version names")
    if running.get("image_id") != digest:
        return verdict("fail", "the running container's image ID isn't the attested digest")
    if not any(attested(st, digest, version["commit"]) for st in statements_):
        return verdict("fail", f"no attestation that {DEPLOY_WORKFLOW} built it from that commit")
    keep = tuple(running.get("volumes", [])) + tuple(allowed_diff)
    changed = [line.split(" ", 1)[1] for line in running.get("diff", []) if " " in line]
    # A folder above a mount is one Docker made for it; the files under it get lines of their own.
    outside = [p for p in changed if not any(p == k or p.startswith(k.rstrip("/") + "/") or k.startswith(p.rstrip("/") + "/")
                                             for k in keep)]
    if outside:
        return verdict("fail", f"{len(outside)} file(s) changed in the container outside its volumes")
    # gh's own check is a second opinion, kept with the evidence: it fails for reasons of its own
    # (not signed in, offline), and the attestation above has already been checked.
    gh = gh_verify(version["image"])
    if gh is not None:
        evidence["gh_attestation_verify"] = gh
        public["gh_verified"] = gh["ok"]
    return verdict("pass")


# --- The privacy checks, over app1's report of facts -------------------------------------------


def _ts(text: str) -> datetime.datetime:
    return datetime.datetime.strptime(text[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)


def _has_key(obj, keys) -> bool:
    if isinstance(obj, dict):
        return any(k in keys or _has_key(v, keys) for k, v in obj.items())
    if isinstance(obj, list):
        return any(_has_key(v, keys) for v in obj)
    return False


# Log drivers that keep a container's log on app1, where the counts above read it.
KEPT_HERE = {"json-file", "local", "none"}


def privacy_checks(facts: dict, expected: dict) -> list:
    """One check per privacy promise the report can back (checks.md)."""
    out = []

    def add(name, ok, reason, evidence, public):
        out.append(Check(name, "pass" if ok else "fail", "" if ok else reason, evidence, public))

    containers, listed = facts.get("containers", []), expected.get("containers", {})
    names = [c["name"] for c in containers]
    extra = [n for n in names if n not in listed]
    # Where expected.json pins an image, the container runs that one.
    swapped = [c["name"] for c in containers if listed.get(c["name"], {}).get("repo_digest")
               and c.get("repo_digest") != listed[c["name"]]["repo_digest"]]
    allowed = expected.get("host_processes", [])
    host = [f"{p.get('unit', '?')} {p['exe']}" for p in facts.get("processes", []) if not p.get("container")]
    stray = sorted({e for e in host if not any(fnmatch.fnmatch(e, a) for a in allowed)})
    # Published: containers by name, host programs only counted (which runs maps the server).
    parts = extra + [f"{n} on another image" for n in swapped] + ([f"{len(stray)} host program(s)"] if stray else [])
    add("nothing else runs", not parts, "not expected: " + ", ".join(parts),
        {"containers": names, "host_processes": sorted(set(host)), "unexpected": extra + swapped + stray},
        {"containers": len(names), "unexpected_containers": len(extra), "other_images": len(swapped),
         "unexpected_host_programs": len(stray), "images": {c["name"]: c.get("image_id", "") for c in containers}})

    counts = facts.get("log_counts", {})
    noisy = [n for n, c in counts.get("containers", {}).items() if c.get("addresses") or c.get("requests")]
    matches = lambda name, patterns: any(fnmatch.fnmatch(name, p) for p in patterns)  # noqa: E731
    units, request_units = expected.get("journal_address_units", []), expected.get("journal_request_units", [])
    journal = counts.get("journal", {})
    other = [u for u, c in journal.items() if not matches(u, units) and (
        c.get("addresses") or (c.get("requests") and not matches(u, request_units)))]
    allowed_files = expected.get("log_files_with_addresses", [])
    files = facts.get("log_files", {})
    noisy_files = [p for p, c in files.items() if "access" in os.path.basename(p)
                   or ((c.get("addresses") or c.get("requests")) and not matches(p, allowed_files))]
    # A driver that sends logs off the box (syslog, gelf, fluentd...) would keep them where no count reaches.
    drivers = [c.get("log_driver", "") for c in facts.get("containers", [])]
    drivers.append(facts.get("daemon_logging", {}).get("log-driver", "json-file"))
    away = sorted({d for d in drivers if d not in KEPT_HERE})
    parts = [f"{n} {what}" for n, what in ((len(noisy), "container log(s)"), (len(other), "journal unit(s)"),
                                            (len(noisy_files), "log file(s)")) if n]
    reason = ("addresses or requests in " + ", ".join(parts) if parts else "") + (
        ("; " if parts else "") + "logs sent off the box by " + ", ".join(away) if away else "")
    add("no request logs", not parts and not away, reason,
        {"log_counts": counts, "log_files": files, "log_drivers": drivers},
        {"container_logs_with_addresses": len(noisy), "other_journal_units_with_addresses": len(other),
         "log_files_with_addresses": len(noisy_files), "log_drivers_elsewhere": len(away),
         "ssh_journal_lines_with_addresses": sum(c.get("addresses", 0) for u, c in journal.items() if matches(u, units))})

    caddy = facts.get("caddy", {})
    add("caddy logs no requests", not caddy.get("access_logging", True),
        "Caddy's running config writes an access log",
        {"logging": caddy.get("logging"), "access_logging": caddy.get("access_logging")},
        {"access_logging": bool(caddy.get("access_logging", True))})

    columns, listed = facts.get("mailbox_columns", {}), expected.get("mailbox_columns", {})
    undeclared = sorted(f"{t}.{c}" for t, cs in columns.items() for c in cs if c not in listed.get(t, []))
    add("no undeclared fields", bool(columns) and not undeclared,
        f"columns expected.json doesn't list: {', '.join(undeclared)}" if undeclared else "the mailbox's columns weren't read",
        {"mailbox_columns": columns}, {"undeclared": undeclared})

    left, young = facts.get("expired_messages_left"), facts.get("messages_under_365_days") is True
    add("delivered changes deleted", left == 0 and young,
        f"{left} message(s) more than a day past their expiry" if left != 0 else "a message is older than 365 days",
        {"expired_messages_left": left, "messages_under_365_days": young},
        {"expired_messages_left": left, "messages_under_365_days": young})

    now = _ts(facts.get("host", {}).get("time", "1970-01-01T00:00:00"))
    dates = facts.get("backup_dates", [])
    oldest = max(((now - _ts(d)).total_seconds() / 86400 for d in dates), default=0.0)
    add("backups 14 days at most", oldest < 15, f"the oldest backup is {oldest:.1f} days old",
        {"backup_dates": dates}, {"backups": len(dates), "oldest_days": round(oldest, 1)})

    rules = facts.get("nft_ruleset", {})
    copying = _has_key(rules, {"dup", "fwd", "log", "queue"})
    add("no packet copying", not copying, "a firewall rule copies or logs packets",
        {"nft_ruleset": rules}, {"copies_or_logs_packets": copying})
    return out


# --- The same machine: app1 signs our challenge with the key of the certificate the names serve --

OPENSSL = os.environ.get("BRAMBLE_ATTEST_OPENSSL", "openssl")
CHALLENGE_CONTEXT = b"bramble-attest/v1 challenge\x00"


def challenge_message(host: str, challenge: bytes) -> bytes:
    return CHALLENGE_CONTEXT + host.encode() + b"\x00" + challenge


# Cloudflare's published ranges (https://www.cloudflare.com/ips/): a name answering from one is
# behind the emergency proxy, whatever certificate the edge shows.
CLOUDFLARE_RANGES = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
)


def cloudflare_address(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(r) for r in CLOUDFLARE_RANGES if ipaddress.ip_network(r).version == a.version)


def served_cert(host: str, port: int = 443, context=None):
    """The certificate `host` serves to anyone, DER, and the address that served it."""
    ctx = context or ssl.create_default_context()
    with socket.create_connection((host, port), timeout=20) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            return tls.getpeercert(binary_form=True), tls.getpeername()[0]


def _openssl(args, data: bytes = b"") -> subprocess.CompletedProcess:
    return subprocess.run([OPENSSL, *args], input=data, capture_output=True, timeout=30)


def behind_cloudflare(issuer: str) -> bool:
    """Whether `openssl x509 -issuer` names Cloudflare as the issuing organisation, as OpenSSL 3.0
    (O = "Cloudflare, Inc."), OpenSSL 3.2 on (O=Cloudflare\\, Inc.) and LibreSSL (/O=Cloudflare, Inc.) print it."""
    return re.search(r'(?:^|[/,=\s])O\s*=\s*"?Cloudflare\b', issuer) is not None


def check_same_machine(host, served_der: bytes, report_cert_der: bytes, signature: bytes, challenge: bytes,
                       peer: str = "") -> Check:
    name = f"the same machine serves {host}"
    public = {"cert_sha256": hashlib.sha256(served_der).hexdigest()}
    evidence = dict(public, report_cert_sha256=hashlib.sha256(report_cert_der).hexdigest(), peer=peer)
    if peer and cloudflare_address(peer):
        return Check(name, "could not check", "behind the emergency proxy", evidence, public)
    with tempfile.TemporaryDirectory() as d:
        cert = os.path.join(d, "served.pem")
        with open(cert, "w") as f:
            f.write(ssl.DER_cert_to_PEM_cert(served_der))
        issuer = _openssl(["x509", "-in", cert, "-noout", "-issuer"]).stdout.decode(errors="replace")
        if behind_cloudflare(issuer):
            return Check(name, "could not check", "behind the emergency proxy", evidence, public)
        if served_der != report_cert_der:
            return Check(name, "fail", "app1 holds another certificate than the one served", evidence, public)
        key = os.path.join(d, "served.pub")
        with open(key, "wb") as f:
            f.write(_openssl(["x509", "-in", cert, "-noout", "-pubkey"]).stdout)
        sig = os.path.join(d, "sig")
        with open(sig, "wb") as f:
            f.write(signature)
        ok = _openssl(["dgst", "-sha256", "-verify", key, "-signature", sig], challenge_message(host, challenge))
    evidence["openssl"] = (ok.stdout + ok.stderr).decode(errors="replace").strip()[-500:]
    if ok.returncode != 0:
        return Check(name, "fail", "app1's signature doesn't verify with the served certificate", evidence, public)
    return Check(name, "pass", "", evidence, public)


# --- Signing with the volunteer's SSH agent ----------------------------------------------------


class AgentError(Exception):
    pass


def ssh_string(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _read_string(buf: bytes, at: int):
    n = struct.unpack(">I", buf[at:at + 4])[0]
    return buf[at + 4:at + 4 + n], at + 4 + n


def parse_pubkey(line: str, where: str = "the key") -> bytes:
    """The 32 raw bytes of an `ssh-ed25519 AAAA...` line (Sigsum's only key type)."""
    fields = line.split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519":
        raise KeyError(f"{where} isn't an ssh-ed25519 public key (Sigsum signs with Ed25519 only)")
    blob = base64.b64decode(fields[1])
    kind, at = _read_string(blob, 0)
    key, _ = _read_string(blob, at)
    if kind != b"ssh-ed25519" or len(key) != 32:
        raise KeyError(f"{where} isn't an ssh-ed25519 public key")
    return key


def read_pubkey(path: str) -> bytes:
    with open(os.path.expanduser(path)) as f:
        return parse_pubkey(f.read(), path)


def _key_blob(pubkey: bytes) -> bytes:
    return ssh_string(b"ssh-ed25519") + ssh_string(pubkey)


def _agent(request: bytes, sock_path: str) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(30)
        s.connect(sock_path)
        s.sendall(ssh_string(request))
        head = b""
        while len(head) < 4:
            chunk = s.recv(4 - len(head))
            if not chunk:
                raise AgentError("the agent closed the connection")
            head += chunk
        n = struct.unpack(">I", head)[0]
        body = b""
        while len(body) < n:
            chunk = s.recv(n - len(body))
            if not chunk:
                raise AgentError("the agent closed the connection")
            body += chunk
    return body


def agent_has_key(pubkey: bytes, sock_path: str) -> bool:
    answer = _agent(bytes([11]), sock_path)  # SSH_AGENTC_REQUEST_IDENTITIES
    if not answer or answer[0] != 12:
        raise AgentError("the agent didn't list its keys")
    count, at = struct.unpack(">I", answer[1:5])[0], 5
    for _ in range(count):
        blob, at = _read_string(answer, at)
        _, at = _read_string(answer, at)
        if blob == _key_blob(pubkey):
            return True
    return False


def agent_sign(data: bytes, pubkey: bytes, sock_path: str) -> bytes:
    """A raw Ed25519 signature over `data`, made by the agent holding `pubkey`."""
    answer = _agent(bytes([13]) + ssh_string(_key_blob(pubkey)) + ssh_string(data) + struct.pack(">I", 0), sock_path)
    if not answer or answer[0] != 14:
        raise AgentError("the agent refused to sign (is the key loaded, and is it Ed25519?)")
    sig_blob, _ = _read_string(answer, 1)
    kind, at = _read_string(sig_blob, 0)
    sig, _ = _read_string(sig_blob, at)
    if kind != b"ssh-ed25519" or len(sig) != 64:
        raise AgentError("the agent's signature isn't Ed25519")
    return sig


SPKI_ED25519 = bytes.fromhex("302a300506032b6570032100")


def ed25519_verify(pubkey: bytes, data: bytes, sig: bytes) -> bool:
    """With `openssl pkeyutl` (OpenSSL 3; macOS's LibreSSL has no Ed25519)."""
    pem = "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(SPKI_ED25519 + pubkey).decode() + "\n-----END PUBLIC KEY-----\n"
    with tempfile.TemporaryDirectory() as d:
        k, m, g = (os.path.join(d, n) for n in ("k.pem", "m", "s"))
        for path, content in ((k, pem.encode()), (m, data), (g, sig)):
            with open(path, "wb") as f:
                f.write(content)
        p = _openssl(["pkeyutl", "-verify", "-pubin", "-inkey", k, "-rawin", "-in", m, "-sigfile", g])
    return p.returncode == 0


# --- Sigsum (log.md v1) -------------------------------------------------------------------------

# The logs of the sigsum-generic-2025-1 policy Bramble's releases use (bramble-sh/bramble
# scripts/sigsum-monitor.ts); results go to the first.
SIGSUM_LOGS = [
    ("https://seasalp.glasklar.is", "0ec7e16843119b120377a73913ac6acbc2d03d82432e2c36b841b09a95841f25"),
    ("https://ginkgo.tlog.mullvad.net", "f00c159663d09bbda6131ee1816863b6adcacfe80b0b288000b11aba8fe38314"),
]
# The same policy's witnesses, two of which must cosign a tree head (check_log.py).
SIGSUM_WITNESSES = [
    ("witness.glasklar.is", "b2106db9065ec97f25e09c18839216751a6e26d8ed8b41e485a563d3d1498536"),
    ("witness.mullvad.net", "15d6d0141543247b74bab3c1076372d9c894f619c376d64b29aa312cc00f61ad"),
    ("tillitis.se/tillitis-witness-1", "076be8c9ee7ea60916f0df3608c945d7730082ecb37749dad2c9ed339fea770c"),
]
SIGSUM_QUORUM = 2
LEAF_NAMESPACE = b"sigsum.org/v1/tree-leaf\x00"


class SigsumRefused(Exception):
    def __init__(self, status: int, text: str):
        super().__init__(f"Sigsum answered {status}: {text[:200]}")
        self.status = status


def leaf_message(result_bytes: bytes) -> bytes:
    """What add-leaf sends; the log stores its hash."""
    return hashlib.sha256(result_bytes).digest()


def leaf_checksum(result_bytes: bytes) -> bytes:
    """What the log stores and monitors match: sha256(sha256(result))."""
    return hashlib.sha256(leaf_message(result_bytes)).digest()


def signed_data(result_bytes: bytes) -> bytes:
    """The 56 bytes the volunteer's key signs, for Sigsum and for app1's log alike."""
    return LEAF_NAMESPACE + leaf_checksum(result_bytes)


def leaf_hash(checksum: bytes, signature: bytes, pubkey: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + checksum + signature + hashlib.sha256(pubkey).digest()).digest()


def _sigsum(url: str, body: bytes = None, headers=None):
    req = urllib.request.Request(url, data=body, headers={"User-Agent": "bramble-attest", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _fields(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        k, _, v = line.partition("=")
        if k:
            out.setdefault(k, []).append(v)
    return out


def submit(log_url: str, message: bytes, signature: bytes, pubkey: bytes, token: str, tries: int = 20) -> None:
    """add-leaf until the log answers 200 (committed); 202 means ask again."""
    body = f"message={message.hex()}\nsignature={signature.hex()}\npublic_key={pubkey.hex()}\n".encode()
    for _ in range(tries):
        status, text = _sigsum(f"{log_url}/add-leaf", body, {"Sigsum-Token": token})
        if status == 200:
            return
        if status != 202:
            raise SigsumRefused(status, text)
        time.sleep(3)
    raise SigsumRefused(202, "accepted but never committed")


def inclusion_proof(log_url: str, leaf_hash_: bytes, timeout_s: int = 120) -> dict:
    """The leaf's place in a signed tree head, once the log has sequenced it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status, text = _sigsum(f"{log_url}/get-tree-head")
        if status == 200:
            head = _fields(text)
            size = int(head["size"][0])
            status, text = _sigsum(f"{log_url}/get-inclusion-proof/{size}/{leaf_hash_.hex()}")
            if status == 200:
                proof = _fields(text)
                return {"log": log_url, "size": size, "root_hash": head["root_hash"][0], "tree_head": head,
                        "leaf_index": int(proof["leaf_index"][0]), "node_hash": proof.get("node_hash", [])}
        if time.monotonic() > deadline:
            raise SigsumRefused(status, "the leaf wasn't in a tree head in time")
        time.sleep(5)


# --- The run ------------------------------------------------------------------------------------

HERE = os.path.dirname(os.path.abspath(__file__))
HOST_KEYS = os.path.join(HERE, "app1_host_keys")
# app1, by a name the emergency proxy never covers (TURN can't go through it); its keys are pinned
# as bramble-app1. The names being checked (HOSTS) may be proxied: then they can't be checked.
SSH_HOST = "turn.bramble.sh"
PUBLIC_LOG = "https://bramble.sh/attest/log.jsonl"
HOSTS = ("mailbox.bramble.sh", "relay.bramble.sh")
SERVICES = {"mailbox": "mailbox-mailbox-1", "relay": "relay-relay-1"}
DEPLOYS = f"https://raw.githubusercontent.com/{REPO}/deploys/deploys.jsonl"
OCI = ("application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, "
       "application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json")


class SSHError(Exception):
    def __init__(self, code: int, stderr: str):
        super().__init__(f"ssh exited {code}: {stderr[-300:]}")
        self.code, self.stderr = code, stderr


def ssh(cfg: Config, request: str, stdin: bytes = b"") -> bytes:
    p = subprocess.run(
        # None of the volunteer's own config: an agent forwarded to a box gone bad would sign for it.
        ["ssh", "-F", "/dev/null", "-a", "-x", "-T", "-o", "ClearAllForwardings=yes", "-o", "UpdateHostKeys=no",
         "-o", "GlobalKnownHostsFile=/dev/null", "-o", f'UserKnownHostsFile="{HOST_KEYS}"',
         "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=bramble-app1", "-o", "IdentitiesOnly=yes",
         "-o", "BatchMode=yes", "-i", os.path.expanduser(cfg.key_path), f"{cfg.user}@{SSH_HOST}", request],
        input=stdin, capture_output=True, timeout=180,
    )
    if p.returncode != 0:
        raise SSHError(p.returncode, p.stderr.decode(errors="replace"))
    return p.stdout


def running(facts: dict, service: str) -> dict:
    for c in facts.get("containers", []):
        if c.get("name") == SERVICES.get(service):
            return {k: c.get(k) for k in ("repo_digest", "image_id", "diff", "volumes")}
    return {}


def _json(url: str, headers=None, missing=None):
    try:
        return json.loads(fetch(url, headers))
    except urllib.error.HTTPError as e:
        if e.code == 404 and missing is not None:
            return missing
        raise


def versions_now() -> dict:
    """Each service's /version, read before app1's report, so a deploy landing meanwhile shows."""
    out = {}
    for service in SERVICES:
        try:
            out[service] = _json(f"https://{service}.bramble.sh/version")
        except (OSError, ValueError):
            pass
    return out


def _published_code(service: str, facts: dict, expected: dict, version_before=None) -> Check:
    version = _json(f"https://{service}.bramble.sh/version")
    if not isinstance(version, dict) or not isinstance(version.get("image"), str):
        raise ValueError(f"{service}'s /version isn't the shape it should be")
    deploys = [json.loads(l) for l in fetch(DEPLOYS).decode().splitlines() if l.strip()]
    digest = digest_of(version.get("image", ""))
    api = _json(f"https://api.github.com/repos/{REPO}/attestations/{digest}",
                {"Accept": "application/vnd.github+json"}, missing={"attestations": []})
    token = _json(f"https://ghcr.io/token?scope=repository:bramble-sh/{service}:pull")["token"]
    auth = {"Authorization": f"Bearer {token}", "Accept": OCI}

    def manifest(d):
        return _json(f"https://ghcr.io/v2/bramble-sh/{service}/manifests/{d}", auth)

    allowed = expected.get("containers", {}).get(SERVICES[service], {}).get("allowed_diff", [])
    return check_published_code(service, version, deploys, statements(api), running(facts, service),
                                config_digest(manifest(digest), manifest), allowed, version_before)


def run_checks(facts: dict, challenge: bytes, expected: dict, cfg: Config, before=None) -> list:
    out = []
    for host in HOSTS:
        try:
            mine = facts.get("certs", {}).get(host, {})
            der, peer = served_cert(host)
            out.append(check_same_machine(host, der, base64.b64decode(mine.get("der", "")),
                                          base64.b64decode(mine.get("signature", "")), challenge, peer))
        except Exception as e:  # noqa: BLE001 (what app1 or the network says can't stop a run)
            out.append(Check(f"the same machine serves {host}", "could not check", f"couldn't reach {host}",
                             {"error": str(e)[:300]}, {}))
    for service in SERVICES:
        try:
            out.append(_published_code(service, facts, expected, (before or {}).get(service)))
        except Exception as e:  # noqa: BLE001
            out.append(Check(f"{service} runs the published code", "could not check",
                             "GitHub, the registry or the service didn't answer as expected", {"error": str(e)[:300]}, {}))
    try:
        return out + privacy_checks(facts, expected)
    except Exception as e:  # noqa: BLE001
        return out + [Check("app1 answers", "could not check", "app1's report isn't the shape it should be",
                            {"error": str(e)[:300]}, {})]


def script_commit() -> str:
    p = subprocess.run(["git", "-C", HERE, "rev-parse", "HEAD"], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else "unknown"


def local_log(env) -> str:
    d = os.path.join(env.get("HOME") or os.path.expanduser("~"), ".bramble-attest")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return os.path.join(d, "log.jsonl")


def _append(path: str, record: dict) -> None:
    with open(path, "a") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def _records(path: str) -> list:
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(l) for l in f if l.strip()]


def _result_sha(line: dict) -> str:
    return hashlib.sha256(canonical(line["result"])).hexdigest()


# Refusals worth trying again on a later run: a box answering with another key (perhaps someone on
# the network path, once), a clock ahead of app1's. The rest (the line's shape) never change.
RETRYABLE = ("app1's SSH host key", "refused: its time is in the future")


def refused_for_good(e: SSHError) -> str:
    """Why app1 will never take this line, or "" when trying again may work."""
    if "IDENTIFICATION HAS CHANGED" in e.stderr or "Host key verification failed" in e.stderr:
        return "app1's SSH host key isn't the pinned one"
    if e.code == 1 and "refused" in e.stderr:
        return e.stderr.strip().splitlines()[-1][:200]
    return ""


def publish_pending(cfg: Config, log: str, pubkey: bytes) -> int:
    """Sigsum first, then app1's log, oldest first. A line app1 refuses for good (or a box with
    another host key) is recorded as on Sigsum only, so it never blocks the ones after it; anything
    else that fails keeps the rest for the next run. Returns how many reached Sigsum."""
    records = _records(log)
    done = {r["published"] for r in records if "published" in r}
    pending = [r["pending"] for r in records if "pending" in r and _result_sha(r["pending"]) not in done]
    count = 0
    for line in pending:
        rb, sig = canonical(line["result"]), bytes.fromhex(line["signature"])
        record = {"published": _result_sha(line)}
        try:
            submit(SIGSUM_LOGS[0][0], leaf_message(rb), sig, pubkey, cfg.token)
            record["proof"] = inclusion_proof(SIGSUM_LOGS[0][0], leaf_hash(leaf_checksum(rb), sig, pubkey))
            ssh(cfg, "append", canonical(line) + b"\n")
        except SSHError as e:
            why = refused_for_good(e)
            if not why:
                print(f"bramble-attest: not published yet, kept for the next run: {e}", file=sys.stderr)
                break
            print(f"bramble-attest: on Sigsum, but app1's log refused it: {why}", file=sys.stderr)
            record["app1"] = why
        except (SigsumRefused, OSError) as e:
            print(f"bramble-attest: not published yet, kept for the next run: {e}", file=sys.stderr)
            break
        _append(log, record)
        count += 1
    return count


def public_log() -> list:
    return fetch(PUBLIC_LOG).decode().splitlines()


def heal(cfg: Config, log: str) -> int:
    """Sends app1 again any result published from here that its public log lacks: a restore from
    the night's backup loses the lines appended since, and the appender keeps a line only once."""
    records = _records(log)
    lines = {_result_sha(r["pending"]): r["pending"] for r in records if "pending" in r}
    try:
        public = set(public_log())
    except (OSError, ValueError):
        return 0
    sent = 0
    for r in records:
        line = lines.get(r.get("published", ""))
        later = "app1" not in r or r["app1"].startswith(RETRYABLE)
        if line and later and canonical(line).decode() not in public:
            try:
                ssh(cfg, "append", canonical(line) + b"\n")
            except (SSHError, OSError):
                break
            sent += 1
    return sent


def exit_code(checks) -> int:
    verdicts = {c.verdict for c in checks}
    return 1 if "fail" in verdicts else 2 if "could not check" in verdicts else 0


def main(argv, env) -> int:
    try:
        cfg = Config.from_env(env)
        pubkey = read_pubkey(cfg.key_path)
        sock = env.get("SSH_AUTH_SOCK", "")
        if not sock or not agent_has_key(pubkey, sock):
            raise ConfigError(f"your SSH agent doesn't hold {cfg.key_path}: add it to the agent first")
    except (ConfigError, KeyError, OSError, AgentError, ValueError, struct.error) as e:
        print(f"bramble-attest: {e}", file=sys.stderr)
        return 3
    log = local_log(env)
    challenge = os.urandom(32)
    report, facts = b"", {}
    before = versions_now()
    try:
        report = ssh(cfg, f"report {challenge.hex()}")
        facts = json.loads(report)
        with open(os.path.join(HERE, "expected.json")) as f:
            checks = run_checks(facts, challenge, json.load(f), cfg, before)
    except SSHError as e:
        if "IDENTIFICATION HAS CHANGED" in e.stderr or "Host key verification failed" in e.stderr:
            checks = [Check("the pinned SSH host key", "fail", "app1's SSH host key isn't the one this repo pins",
                            {"ssh": e.stderr[-500:]}, {})]
        else:
            checks = [Check("app1 answers", "could not check", "app1 didn't answer over SSH", {"ssh": e.stderr[-500:]}, {})]
    except (ValueError, subprocess.TimeoutExpired) as e:
        checks = [Check("app1 answers", "could not check", "app1's report couldn't be read or took too long",
                        {"error": str(e)[:300]}, {})]
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    entry = result_entry(checks, pubkey.hex(), hashlib.sha256(report).hexdigest(), script_commit(), now)
    try:
        signature = agent_sign(signed_data(canonical(entry)), pubkey, sock)
    except (AgentError, OSError) as e:
        print(f"bramble-attest: your SSH agent didn't sign the result, so nothing was published: {e}", file=sys.stderr)
        return 3
    # The challenge too: with it, anyone shown the report can check app1's signatures in it again.
    _append(log, {"pending": {"result": entry, "key": pubkey.hex(), "signature": signature.hex()},
                  "report": facts, "challenge": challenge.hex()})
    published = publish_pending(cfg, log, pubkey)
    heal(cfg, log)
    for c in checks:
        print(f"{c.verdict:16} {c.name}{': ' + c.reason if c.reason else ''}")
    print(f"published {published} result(s); your log: {log}")
    return exit_code(checks)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], os.environ))
