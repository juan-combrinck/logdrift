# LogDrift

A small, self-hosted **SIEM + EDR for Windows**, written in Rust. I built it to monitor a real fleet of office PCs
and still run it in production. This repository is a cleaned copy of the source: everything specific to that
deployment (addresses, names, keys, certificates, data) has been removed or replaced with examples.

**What it does**
- **Collects** Windows security events (logons, process starts with command lines, PowerShell script blocks,
  new users/services/tasks, log clearing, DNS through Sysmon) and file changes in persistence locations.
- **Detects** with YAML rules mapped to MITRE ATT&CK: single-event rules, counting rules (e.g. 5 failed logons
  in 10 minutes per user and source), sequence rules (a success *after* failures; a new user *then* an admin-group
  change), per-PC exceptions with rate limits, and a Sigma importer for simple rules.
- **Investigates** in a web dashboard: incident tickets with a timeline, process trees, "what happened" stories,
  per-PC baselines, entity pages for PCs and IP addresses, and on-click VirusTotal lookups.
- **Responds**: run a command, isolate or un-isolate a host, watch or take control of the screen, send a file.
  Every one of these needs a **signed approval from a physical key stick**.

![Overview](docs/screenshots/overview.png)

> **About the screenshots.** None of them come from the real deployment. They show this exact code running
> locally, fed with a made-up office ("Acme Logistics": five PCs, five users and five simulated attacks) by
> [`demo/seed_demo.py`](demo/seed_demo.py). Every incident in them was raised by the real detection rules in
> [`collector/rules/basic.yaml`](collector/rules/basic.yaml), not drawn by hand.

## Detections in action

Five attack scenarios, each written as the raw Windows events an agent would send. The collector turned them into
15 incidents with no tuning:

| Scenario (PC) | What the agent saw | Rules that fired | ATT&CK |
|---|---|---|---|
| **Phishing attachment** (Front desk) | Outlook → Word opens `Invoice_88213.docm` → `powershell -W Hidden -EncodedCommand …` → `DownloadString(...)` → `svchost32.exe` runs from `%TEMP%` → scheduled task created | encoded command, download cradle, program from Temp, new scheduled task | T1027, T1105, T1204.002, T1053.005 |
| **Password guessing** (Accounts) | 9 network logon failures for `administrator` from `10.0.0.66`, then a success from the same address | logon failure, *5+ failures in 10 min* (counting rule), *success after failures* (sequence rule) | T1110, T1110.001 |
| **Backdoor account** (Manager) | new user `svc-backup` → added to Administrators a minute later → Defender exclusion added | new user, admin-group change, *new user then admin* (sequence), Defender exclusion | T1136.001, T1098, T1562.001 |
| **Ransomware precursors** (Warehouse) | Defender real-time protection switched off → `vssadmin delete shadows /all /quiet` → Security log cleared | Defender off, shadow copies deleted, log cleared | T1562.001, T1490, T1070.001 |
| **Start-up persistence** (Boardroom) | `helper.lnk` dropped into the user's Startup folder (file-integrity monitoring) | start-up folder changed | T1547.001 |

**An incident explains itself.** The ticket ties the alert to the PC, the user, the parent chain and the
websites those programs looked up, so the first look answers "what happened?" without a log search:

![Incident: phishing chain](docs/screenshots/incident-phishing.png)

**Process tree on the PC** (EDR view): the malicious branch is highlighted inside the normal activity around it.

![Process tree](docs/screenshots/process-tree.png)

**Counting and sequence rules** catch a brute force that *worked*, which a single-event rule can't express:

![Incident: brute force then success](docs/screenshots/incident-bruteforce.png)

<details>
<summary>More screenshots: logs, entities, rules, Console</summary>

**Logs** filtered to suspicious events only (everything that is part of an incident), with identical events grouped:

![Logs](docs/screenshots/logs.png)

**Entities:** every PC with a risk score, plus other devices seen on the network (named from printer drivers
and network-card makers):

![Entities](docs/screenshots/entities.png)

**Analytics:** the rules as readable conditions, a rule builder with "test on the last 7 days", exceptions and a
Sigma import:

![Rules](docs/screenshots/analytics.png)

**LogDrift Console**, the native approval window (built-in look-only demo with made-up data: no keys, no network).
It shows a request after the key stick was used and pulled out again:

![Console](docs/screenshots/console.png)

</details>

## Key insights from running it for real

- **Most of the work is noise, not detection.** In the first 7-day review, about 180 incidents boiled down to a
  few real patterns: vendor updaters running from Temp, Windows' own PowerShell wrappers, PCs going quiet at
  night, and the admin's own approved actions. Fixing those (exact parent/child exceptions, events instead of
  tickets for routine things) mattered more than adding rules.
- **Exceptions must be narrow.** Every allow-list entry matches *both* the child and its exact parent path, so
  `GoogleUpdater` running from Temp is ignored, but a lookalike started by Word is not.
- **Sequence beats volume.** "5 failed logons" is noise on a real network (mistyped passwords). "A success
  *after* 5 failures from the same address" is what's worth waking up for.
- **The response path is the biggest risk in an EDR.** That's why the server can only carry signed commands and
  never create them, and why every response action needs the key stick (details below).
- **SQLite goes a long way.** About a million events on a small server: the slow part was one query shape, not the
  database (see *Performance note*).

## Architecture

```
 Windows PCs                          Linux server                          Admin laptop
┌──────────────────────┐   HTTPS    ┌───────────────────────────┐  HTTPS  ┌──────────────────────────┐
│ agent  (Rust, SYSTEM)│──────────▶ │ collector (Rust)           │◀────────│ browser: dashboard       │
│  · event log reader  │  pinned    │  · ingest, rules, tickets  │         │  (asks, never signs)     │
│  · inventory, FIM    │  cert      │  · SQLite (WAL)            │         └──────────────────────────┘
│  · verifies + runs   │◀────────── │  · carries signed commands │◀────────┌──────────────────────────┐
│    SIGNED commands   │ heartbeat  │    (cannot create them)    │  signed │ Console (Rust, egui)     │
│  · live screen/H.264 │            └───────────────────────────┘ command │  + key stick = signature │
└──────────────────────┘                                                  └──────────────────────────┘
```

- `agent/`: Windows service (runs as SYSTEM through Task Scheduler, with a one-minute guard task). It reads events
  with `wevtutil`, keeps a bounded on-disk queue for outages, pins the collector's certificate, updates itself
  only from signed builds, and verifies every command's signature before running it.
- `collector/`: single-binary server (tiny_http + rustls + SQLite). It handles ingest, the rule engine, tickets,
  baselines, the dashboard (`dashboard.html`, embedded), sign-in (password, TOTP recovery, WebAuthn
  fingerprints) and retention.
- `signer/`: key tooling and **LogDrift Console**, a native approval window. It is the only thing that can turn
  a request into a command an agent will accept.
- `server/isolate-text/`: the isolate/un-isolate scripts, which are the single source for the text the
  dashboard and the Console both carry.

## The security model (the part I'm proudest of)

**The server cannot make a PC do anything.** A compromised server, a stolen dashboard password, or an AI assistant
with API access can *ask*, but never *execute*:

1. A request typed in the dashboard (or queued through a narrow API key that can only add to the queue) waits
   on the server in state `approve`.
2. LogDrift Console shows the exact text. To unlock it, the admin needs a **key stick**. That is an Ed25519
   key, either password-sealed with Argon2id + ChaCha20-Poly1305, or sealed to one Windows account with DPAPI.
3. The stick key signs a short-lived **session key** (held in memory only). The session key signs the command:
   `host | action | argument | show-on-screen | issued-at | nonce`.
4. The agent checks everything: the session pass was signed by one of three built-in master keys and has not
   expired; the command is signed by that session; it is addressed to *this* PC; it is less than 5 minutes old;
   and the nonce has never been seen. Commands are rate-limited per hour.
5. Agent updates use the same keys, and the version number is part of what is signed, so an old build can't be
   replayed.

Other details that took real iteration:
- **Isolation that is fully reversible.** Isolate first exports a snapshot of the whole Windows Firewall, then
  blocks everything except the agent's own connection and DHCP (without DHCP, an isolated PC loses its lease and
  drops off the network for good). If any step fails it rolls back. Un-isolate re-imports the snapshot exactly,
  so printers and shares come back as they were.
- **Live sessions without a second tool.** H.264 through Windows' built-in Media Foundation encoder (loaded at run
  time, no bundled codec), decoded in the browser with WebCodecs, with a JPEG fallback. Input goes through
  `SendInput`, and the session follows UAC and sign-in desktops when it runs as SYSTEM.
- **Stop always wins.** The collector counts presses of "Stop", and every heartbeat carries the count, so one lost
  reply cannot lose a stop. A session request cancelled before approval can't be approved later.
- **Tamper resistance, honestly scoped.** The install folder is owned by SYSTEM, and two scheduled tasks re-create
  each other. Every repair is reported as a high-severity incident. Removal needs a removal key from the
  install stick.
- **Noise control.** Windows-generated PowerShell wrapper blocks (CIM/printer cmdlets) are stored truncated
  with a hash, but rules still see them whole. Routine vendor updaters are allow-listed with exact parent/child
  conditions. Silent agents and routine approved commands are recorded as events, not tickets.

## Performance note

With about a million events, the dashboard's host list took 2-3 s per call, and every page asked for it every
10 s through a single SQLite connection. Removing a JOIN that forced a full scan, adding a covering index on
`(host, ts)` and caching the result for 20 s brought it to about 0.1 s. Each PC's own page got about 10x
faster from a second index on `(host, etype)`.

## Building

Rust stable. The agent is Windows-only. The collector targets Linux but builds and tests on Windows too.

```
cd collector && cargo test && cargo build --release
cd signer    && cargo test && cargo build --release --bin console
cd agent     && cargo test && cargo build --release
```

`signer/keys/*.pub` are **throwaway demo keys** (their private halves were discarded), so everything compiles
but nothing can be signed. See `signer/keys/README.md` to make your own. The example collector address is
`10.0.0.20:8443`, and fingerprint sign-in expects the host name `logdrift.local`. Change both for your network.

## Status and honesty

- Built and run by one person for a small office fleet. It is not a commercial product, and it has not had an
  external audit.
- Developed with AI assistance (Claude Code) as a pair programmer. I set the requirements and the security
  rules, reviewed the work, and tested it on real machines.
- Agents support Windows 10/11. Parts were written to work on Windows 7, but that is not maintained.
