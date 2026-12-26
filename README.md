# bramble-attest

Volunteers check Bramble's server against its privacy page, and publish what they find.

Bramble's mailbox and sync relay run on one server. Its privacy page says what that server keeps:
no request logs, nothing about you beyond what it lists, changes deleted once delivered, backups
kept 14 days at most. This script lets a volunteer check those claims from the inside, and publish
the result where Bramble can't remove it.

## What it checks

From an SSH account of your own on the server, which can do nothing but this, the script asks for
a report of how the server is set up. On your computer, it then checks that:

- the server you reached is the one serving mailbox.bramble.sh and relay.bramble.sh (it signs a
  fresh challenge with the key of the certificate those names serve)
- the mailbox and the relay run the code GitHub built from the public source, unchanged
- nothing else runs
- no request logs are kept, and the mailbox stores nothing the privacy page doesn't list
- old changes and backups are deleted on time
- nothing copies traffic elsewhere

[checks.md](checks.md) lists each check, the privacy sentence it backs, and what makes it fail.

## What it can't prove

The report comes from a server whose root is Bramble's. It catches mistakes, drift and anything
collecting that shouldn't be; it can't rule out a deliberate lie told by root.

## What you see, and what's published

The report holds settings, digests, column names, dates and counts. Logs are counted, never read
out, and nothing the mailbox stores is in it. Your result, signed with your key, goes to the public
[Sigsum](https://www.sigsum.org) log and to https://bramble.sh/attest/log.jsonl: each check's
verdict (pass, fail or could not check), its reason, a fingerprint of the facts it used, and the
facts that are safe to show. The full report stays on your computer, in `~/.bramble-attest/log.jsonl`.

## Volunteering

Email support@bramble.sh with an Ed25519 SSH public key, and the name you'd like shown, if any.
You get an account and a Sigsum token, privately.

## Running it

You need Python 3.9 or later, `ssh`, `openssl`, and an SSH agent holding your key.

```sh
git clone https://github.com/bramble-sh/bramble-attest
cd bramble-attest
BRAMBLE_ATTEST_USER=attest-<name> \
BRAMBLE_ATTEST_KEY=~/.ssh/<key>.pub \
BRAMBLE_ATTEST_TOKEN='attest.bramble.sh <hex>' \
python3 bramble_attest.py
```

It exits 0 when every check passes, 1 when one fails, 2 when one couldn't be checked, and 3 when
your setup needs fixing first. A result that couldn't be published is kept and sent on your next
run. To run it daily, put the same line in cron, with `SSH_AUTH_SOCK` pointing at your agent.

Please run it at most once a day: the Sigsum token is shared by every volunteer. To stop
volunteering, email us: you're marked retired, and your past results still check.

## Checking the logs

```sh
python3 check_log.py
```

Reads both logs in full, and checks that every result a volunteer logged on Sigsum is in Bramble's
log, and that every entry there is a volunteer's, signed by them. It needs OpenSSL 3. It also runs
here every day, in public.

## License

GPL-3.0
