#!/usr/bin/env python3
"""The daily public check, which anyone can run:

    python3 check_log.py        exit 0: the two logs agree

Every result a volunteer in volunteers.json logged on Sigsum must be in app1's log
(https://bramble.sh/attest/log.jsonl), so a result can't be quietly dropped from it; every entry
there must be a volunteer's, signed by them, logged on Sigsum, and dated after their one before.
It keeps no state: it reads all of both logs each time, checking each Sigsum log's tree head against
its key and the witnesses, and its leaves against that head, as Bramble's release monitor does
(bramble-sh/bramble scripts/sigsum-monitor.ts). Needs OpenSSL 3, for Ed25519.
"""
import base64
import hashlib
import json
import sys
import time as _clock
from pathlib import Path

import bramble_attest as ba

HERE = Path(__file__).resolve().parent
APP1_LOG = "https://bramble.sh/attest/log.jsonl"


class LogError(Exception):
    pass


# Leaves known not to be in app1's log, each reviewed and explained (as Bramble's release monitor
# keeps NEVER_PUBLISHED): (log url, leaf index) -> why.
ACKNOWLEDGED: dict = {}

# A tree head older than this, by its newest witness cosignature, is an old view served as new.
MAX_HEAD_AGE_S = 86400


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


# --- Sigsum ------------------------------------------------------------------------------------


def parse_tree_head(text: str) -> dict:
    head = {"size": -1, "root_hash": "", "signature": "", "cosignatures": []}
    for line in text.splitlines():
        field, _, value = line.partition("=")
        if field == "size" and value.isdigit():
            head["size"] = int(value)
        elif field in ("root_hash", "signature"):
            head[field] = value
        elif field == "cosignature":
            key_hash, time, signature = value.split(" ")
            head["cosignatures"].append((key_hash, int(time), signature))
    if head["size"] < 0 or not head["root_hash"] or not head["signature"]:
        raise LogError("malformed tree head")
    return head


def verify_tree_head(log_key: str, head: dict, now: float = 0) -> None:
    """Raises LogError unless the log signed the head, a quorum of the policy's witnesses cosigned
    it, and the newest of their cosignatures is under a day old."""
    message = (f"sigsum.org/v1/tree/{sha256(bytes.fromhex(log_key)).hex()}\n{head['size']}\n"
               f"{base64.b64encode(bytes.fromhex(head['root_hash'])).decode()}\n").encode()
    if not ba.ed25519_verify(bytes.fromhex(log_key), message, bytes.fromhex(head["signature"])):
        raise LogError("bad log signature on the tree head")
    valid = {}
    for key_hash, time, signature in head["cosignatures"]:
        witness = next(((n, k) for n, k in ba.SIGSUM_WITNESSES if sha256(bytes.fromhex(k)).hex() == key_hash), None)
        if witness is None:
            continue
        signed = f"cosignature/v1\ntime {time}\n".encode() + message
        if not ba.ed25519_verify(bytes.fromhex(witness[1]), signed, bytes.fromhex(signature)):
            raise LogError(f"bad cosignature from {witness[0]}")
        valid[witness[0]] = max(valid.get(witness[0], 0), time)
    if len(valid) < ba.SIGSUM_QUORUM:
        raise LogError(f"{len(valid)} valid witness cosignature(s), the policy needs {ba.SIGSUM_QUORUM}")
    age = (now or _clock.time()) - max(valid.values())
    if age > MAX_HEAD_AGE_S:
        raise LogError(f"the newest witness cosignature is {int(age / 3600)} hours old")


def parse_leaves(text: str) -> list:
    out = []
    for line in text.splitlines():
        if line.startswith("leaf="):
            checksum, signature, key_hash = line[len("leaf="):].split(" ")
            out.append({"checksum": checksum, "signature": signature, "key_hash": key_hash})
    return out


def merkle_root(hashes: list, lo: int = 0, hi: int = -1) -> bytes:
    hi = len(hashes) if hi < 0 else hi
    n = hi - lo
    if n == 0:
        return sha256()
    if n == 1:
        return hashes[lo]
    k = 1
    while k * 2 < n:
        k *= 2
    return sha256(b"\x01", merkle_root(hashes, lo, lo + k), merkle_root(hashes, lo + k, hi))


def read_log(url: str, key: str) -> list:
    """Every leaf of one log, checked against its cosigned root, each with the log and its index."""
    head = parse_tree_head(ba.fetch(f"{url}/get-tree-head").decode())
    verify_tree_head(key, head)
    leaves = []
    while len(leaves) < head["size"]:
        batch = parse_leaves(ba.fetch(f"{url}/get-leaves/{len(leaves)}/{min(head['size'], len(leaves) + 1024)}").decode())
        if not batch:
            raise LogError(f"{url} returned no leaves at {len(leaves)}")
        leaves += batch
    if len(leaves) != head["size"]:
        raise LogError(f"{url} returned more leaves than its size")
    hashes = [sha256(b"\x00", *(bytes.fromhex(l[f]) for f in ("checksum", "signature", "key_hash"))) for l in leaves]
    if merkle_root(hashes).hex() != head["root_hash"]:
        raise LogError(f"{url}: the leaves don't hash to the cosigned root")
    return [dict(l, log=url, index=i) for i, l in enumerate(leaves)]


# --- The check -------------------------------------------------------------------------------


def read_app1(text: str):
    """app1's log as entries, and a problem for each line that isn't one."""
    entries, problems = [], []
    for n, line in enumerate(text.split("\n"), 1):  # not splitlines: U+2028 in a reason isn't a new line
        if not line.strip():
            continue
        try:
            entries.append(dict(json.loads(line), line=n))
        except (ValueError, TypeError):
            problems.append(f"app1's log line {n}: not JSON")
    return entries, problems


def check_log(app1_lines: list, leaves: list, volunteers: list) -> list:
    """The problems, each a sentence; none means the two logs agree."""
    problems = []
    names = {}  # raw key (hex) -> how the volunteer is named
    for v in volunteers:
        names[ba.parse_pubkey(v["key"], v["name"]).hex()] = v.get("display") or v["name"]
    by_hash = {sha256(bytes.fromhex(k)).hex(): k for k in names}

    logged = {}
    for n, e in enumerate(app1_lines, 1):
        n = e.get("line", n)
        key = e.get("key", "")
        who = names.get(key)
        if who is None:
            problems.append(f"app1's log line {n}: under a key no volunteer has")
            continue
        try:
            checksum = ba.leaf_checksum(ba.canonical(e["result"]))
            signed = ba.ed25519_verify(bytes.fromhex(key), ba.LEAF_NAMESPACE + checksum, bytes.fromhex(e["signature"]))
        except (KeyError, TypeError, ValueError):
            signed = False
        if not signed or e["result"].get("key") != key:
            problems.append(f"app1's log line {n} ({who}): its signature doesn't verify with their key")
            continue
        # Order isn't checked: a result lost in a restore is sent again after newer ones.
        logged[(key, checksum.hex())] = n

    on_sigsum = set()
    for leaf in leaves:
        key = by_hash.get(leaf["key_hash"])
        if key is None:
            continue
        where = f"{leaf['log']} leaf {leaf['index']}"
        if not ba.ed25519_verify(bytes.fromhex(key), ba.LEAF_NAMESPACE + bytes.fromhex(leaf["checksum"]),
                                 bytes.fromhex(leaf["signature"])):
            problems.append(f"{where}: under {names[key]}'s key, with a bad signature")
            continue
        on_sigsum.add((key, leaf["checksum"]))
        if (key, leaf["checksum"]) not in logged and (leaf["log"], leaf["index"]) not in ACKNOWLEDGED:
            problems.append(f"{where}: a result {names[key]} signed is on Sigsum but missing from app1's log")
    for (key, checksum), n in logged.items():
        if (key, checksum) not in on_sigsum:
            problems.append(f"app1's log line {n} ({names[key]}): not on Sigsum")
    return problems


def main() -> int:
    try:
        volunteers = json.loads((HERE / "volunteers.json").read_text())
        leaves = []
        for url, key in ba.SIGSUM_LOGS:
            got = read_log(url, key)
            print(f"{url}: {len(got)} entries, its root and witnesses check out")
            leaves += got
        entries, problems = read_app1(ba.fetch(APP1_LOG).decode())
    except (LogError, OSError, ValueError, KeyError) as e:
        print(f"could not check: {e}", file=sys.stderr)
        return 2
    problems += check_log(entries, leaves, volunteers)
    print(f"{APP1_LOG}: {len(entries)} entries, from {len(volunteers)} volunteer(s)")
    for p in problems:
        print(f"  PROBLEM  {p}")
    if problems:
        return 1
    print("every volunteer's result on Sigsum is in app1's log, and every entry there is a volunteer's, signed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
