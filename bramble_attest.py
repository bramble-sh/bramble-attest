#!/usr/bin/env python3
"""Check Bramble's server against its privacy page, as a volunteer, and publish the result.

    python3 bramble_attest.py

Reads a fixed report of facts from app1 over your own SSH user, checks it here against GitHub and
against each privacy promise, signs the result with your SSH key, and records it in Sigsum, in
app1's public log and in ~/.bramble-attest/log.jsonl. See README.md and checks.md.

Python 3.9+, standard library only; uses the `ssh` and `openssl` commands.
"""

import hashlib
import json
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
                "reason": c.reason,
                "fingerprint": fingerprint(c.evidence),
                "public": c.public,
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
        return cls(*(env[n].strip() for n in names))
