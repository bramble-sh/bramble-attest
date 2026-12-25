# The checks

DRAFT, not yet approved for publishing.

Each check backs a sentence of Bramble's privacy page (https://bramble.sh/privacy, as it reads from
24 December 2026) or of its transparency page. Each ends in one of three verdicts: pass, fail, or
could not check (with the reason). What's published is the verdict, a fingerprint of the facts it
used and the facts that are safe to show; the full facts stay on the volunteer's machine.

| Check | What it backs | Fails when |
|---|---|---|
| the same machine | the server you reached is the one serving mailbox.bramble.sh and relay.bramble.sh | the server can't sign a fresh challenge with the key of the certificate those names serve |
| mailbox runs the published code, relay runs the published code | "Our server runs the published code" (transparency) | what runs isn't the newest deploy in the public log, GitHub doesn't attest it was built by server-deploy.yml from main, or files changed in the container outside its data |
| nothing else runs | nothing but the listed services collects anything | a container, or a host program running 5 minutes or more, isn't in expected.json (programs are listed with their systemd unit, so a new collector shows up even when it's Python) |
| no request logs | "We keep no request logs" | a container's log holds an address or a request line, or any log but SSH's and the clock's (the time servers it reached) does, or an access log file exists |
| caddy logs no requests | "keeps no log of it" (the site) | Caddy's running config writes an access log |
| no undeclared fields | the mailbox stores only what the privacy page lists | the mailbox has a table or column expected.json doesn't list (the list is there to read: `mailbox_columns`) |
| delivered changes deleted | "A change is deleted as soon as every device it was meant for has collected it, and after 365 days at the most" | a message is more than a day past its expiry, or older than 365 days |
| backups 14 days at most | "Our encrypted backups keep it for 14 days at most" | a backup is 15 days old or more |
| no packet copying | nothing copies traffic elsewhere | a firewall rule copies (dup, fwd) or logs packets |

What it can't prove: everything here is read from a server whose root is Bramble's. It catches
mistakes, drift and anything collecting that shouldn't be; it can't rule out a deliberate lie told
by root.
