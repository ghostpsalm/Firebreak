# Firebreak

**Observe first. Enforce with confidence.**
Turn real network activity into least-privilege firewall policy.

On-demand tool (no service, no driver) that answers: **which firewall rules
are actually being matched, by which applications, and how often** — so
unused rules can be disabled and used-but-broad rules can be security-vetted.

It works by correlating Windows' own WFP audit events (Security log 5156
allowed / 5157 blocked) against the live WFP filter table and
`Get-NetFirewallRule`.

![Firebreak rule-usage table](assets/screenshots/firebreak.png)

## Download

Grab the latest `firebreak.exe` from the
[**Releases**](https://github.com/ghostpsalm/firebreak/releases/latest) page
and run it. Windows may warn on the unsigned binary — SmartScreen → *More
info → Run anyway*. Firebreak can also update itself in place (**About → Check
for updates**).

**Requires:** Windows 10 or later / Windows Server 2016 or later, and
administrator rights.

### Windows Server

- **Verified** on Server 2022 Datacenter (Desktop Experience, domain-joined):
  the installer, `--check-update`, and `--dump-filters`, which read all 722 WFP
  filters in under half a second.
- **Not yet verified:**
  - the window on Server, with Desktop Experience or on Server Core, and on a
    VM without a GPU;
  - a full collection run on Server (enable → events → report), which would
    also confirm the inbound/outbound direction mapping on real hardware
    ([#9](https://github.com/ghostpsalm/firebreak/issues/9));
  - Group Policy overriding the local audit setting on a domain-joined host;
  - Server 2016 and Server 2019 — only 2022 has been exercised;
  - the command line's console behaviour on Server: the elevation prompt and
    output relay, shell waiting, redirects, exit codes and output encoding;
  - the installer on Server Core.

  These move to the verified list as they are exercised.

#### Server Core and hosts without a display

The window renders through Direct3D 12, falling back to WARP (Windows'
built-in software renderer) when there is no GPU, and then to OpenGL 2.0. If
none of them starts, Firebreak says so instead of exiting silently and points
to the command line, which needs no display. From an elevated prompt:

1. `firebreak enable` — start collecting.
2. Let evidence accrue over the collection window (see below), then
   `firebreak status` to confirm it is still collecting, and `firebreak report`
   or `firebreak rules --unused` for the results.
3. Optionally, `firebreak collect <path>` writes an audit bundle that
   `firebreak review <bundle>` opens on another Windows machine.
4. `firebreak restore` when you are done.

No command edits a firewall rule — disabling or rescoping is done from the
window — so on Server Core Firebreak reports and you act on the findings
yourself.

#### Before enabling auditing on a busy server

Connection auditing records every allowed and blocked connection. On a domain
controller or a management or cluster-orchestration host that can be a lot of
Security log, so weigh it first:

- `wevtutil gl Security` shows the log's current maximum size and retention.
  When Firebreak enables auditing it raises the maximum to 512 MiB if it is
  smaller, leaves a larger one alone, and only warns if the resize fails. On a
  chatty host older security events still roll off faster than before — check
  that suits your retention, or start on a quieter server.
- Once auditing is on, measure the rate over the last hour:

  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5156,5157; StartTime=(Get-Date).AddHours(-1)} | Measure-Object
  ```

- If the host forwards its Security log to a SIEM or event collector, those
  events are forwarded and ingested too, which can carry its own cost.

`firebreak restore` puts both the audit policy and the log size back.

**On a domain-joined host, Group Policy can switch auditing back off** at its
next refresh. `firebreak status` warns when collection Firebreak enabled is
now off, and Firebreak's own Stop button did not do it.

## Start collecting early (important)

Firebreak doesn't capture packets — it reads evidence that **Windows itself
records** once "Filtering Platform Connection" auditing is enabled. That
auditing is off by default, and there is **no retroactive data**: evidence
only accrues from the moment it's switched on. Enable it as early as you can,
then come back — good zero-hit conclusions need the collection window to cover
weekly and monthly activity (backup agents, license checks), so think **weeks,
not hours**.

Two ways to start the clock:

1. **Run Firebreak** and click **Enable connection auditing** — it records the
   prior state first (reversible via `--restore-audit`), then enables auditing
   and grows the Security log so history survives until you return.
2. **No install needed** — run this on the target ahead of time (elevated),
   and Firebreak will adopt the accumulated history whenever you first run it:

   ```
   auditpol /set /subcategory:{0CCE9226-69AE-11D9-BED3-505054503030} /success:enable /failure:enable
   wevtutil sl Security /ms:536870912
   ```

   (The second line grows the Security log to 512 MiB — the default 20 MiB
   rolls over in hours on a busy host, silently discarding your evidence.)

## Build from source

Native on Windows: `cargo build --release`
Cross from Linux: `cargo build --release --target x86_64-pc-windows-gnu`
(needs `mingw64-gcc` and the rustup target). `cargo test` runs on either.

Release binaries come from `./scripts/release-build.sh`, which writes
`dist/firebreak-linux-x86_64` and `dist/firebreak.exe`, then packages the
Linux binary as a `.deb`, `.rpm` and Arch `.pkg.tar.zst` with nfpm
(`packaging/nfpm.yaml`). It links the Linux
binary with `cargo zigbuild` against a **glibc 2.31 baseline** and refuses
the build if the result asks for any newer `GLIBC_` symbol version. The
binary therefore runs on Ubuntu 20.04+, Debian 11+ and RHEL 9+, but not on
RHEL 8 (glibc 2.28). It needs `zig`, `cargo-zigbuild` and `nfpm`
(`nix shell nixpkgs#cargo-zigbuild nixpkgs#zig nixpkgs#nfpm`) as well as the toolchain
above. `./scripts/release-build.sh --check FILE` runs the same glibc check on
any binary. Signing and publishing are separate, manual steps.

## Run

Double-click the exe, or use the Start Menu shortcut, and the UAC prompt comes
up (Firebreak needs admin for audit policy, the Security log, and WFP access).
Only `firebreak --version` and `--help` run without it. The app boots straight to the rule table; everything else happens
on background workers:

1. **First run (auditing off):** the header shows an **Enable connection
   auditing** button. Clicking it records the pre-existing audit state and
   log size (so `--restore-audit` can put the host back exactly as found),
   enables the "Filtering Platform Connection" subcategory, grows the
   Security log to 512 MiB if smaller, snapshots the rule set, and starts
   the collection clock. There is no retroactive data — enable as early as
   possible, then come back days/weeks later. Meanwhile the table already
   shows every rule with its scope and current listeners.
2. **Auditing already on, first run of the tool:** adopts whatever history
   the Security log still holds and analyzes it.
3. **Normal run:** ingests events since the last checkpoint (tracked by
   Security-channel EventRecordID — exact, no re-reads or drops), aggregates
   per-rule usage into `%ProgramData%\firebreak\firebreak.db`, and shows the
   report. Ingestion is a single transaction: a crash rolls back cleanly and
   the rerun cannot double-count.

### Command line

The same executable is a scriptable CLI on both platforms. It behaves like any
console program: the shell waits for it, `>` and pipes capture its output, and
its exit code reaches `$LASTEXITCODE` / `$?`. Run it from an elevated shell (root
on Linux). On Windows an unelevated shell works too: the command asks for
elevation (UAC) and relays the elevated run's output and exit code back.
`firebreak --version` (or `-V`) needs no privileges on either platform.

```
firebreak status [--json]                  collecting? where is the data? since when (Windows)?
firebreak rules  [--unused] [--direction in|out] [--enabled] [--json]
firebreak report [--json]                  the full report (= --no-ui)
firebreak enable                           start collecting (= --enable-only)
firebreak restore                          undo it (= --restore-audit)
firebreak collect [path]                   write an audit bundle (= --collect)
firebreak review <bundle>                  print a bundle's report
```

- Only `enable` and `restore` change the host. `report` no longer switches
  auditing on when it finds it off: it says so and exits 3.
- No command edits a firewall rule. That is done only from the window.
- `rules` prints `?` for a rule that could not be measured, and `--json` gives
  `null`. Neither is ever `0`: zero means measured and never matched.
- Each rule in `--json` has these fields: `name`, `display_name`, `direction`,
  `action`, `enabled`, `scope`, `source`, `hits`, `allow`, `block`, `last_seen`.
- Exit codes: `0` ok, `1` error, `2` bad usage, `3` `status`/`report` on a host
  that is not collecting.
- Progress goes to stderr, so stdout carries only the answer.

Other flags: `--version` / `-V` (prints `firebreak <version> (<os>)`),
`--dump-filters` (diagnostics), `--ui-preview` (mock-data UI), `--db <path>`.

## Audit another PC (offline)

Firebreak can review a machine you're not sitting at. On the target device
(elevated), produce a bundle — rules, network profiles, and the filtered
Security events, zipped together:

```
firebreak.exe --collect
```

Can't run the exe on that box? **Settings → Save collection script (.ps1)…**
writes a standalone PowerShell collector that produces the same bundle.

Bring the `firebreak-export-<host>-<stamp>.zip` back to a Windows machine and
open it with `firebreak --review <bundle>` (add `--no-ui`, or use
`firebreak review <bundle>`, for a text report) or **Settings → Import
Firebreak export…**. It analyses that device's rules against its own events —
a **read-only** review session (you can't reach out and change another
machine's firewall, so Apply is disabled). The bundle carries a Security log,
and replaying it needs the Windows event API, so it opens only on Windows; on
Linux `review` says so and exits 1. (A bundle collected on Linux carries
totals instead and opens on either platform.) The target must have had
connection auditing running first (see above), or there'll be no events to
collect.

## What you see

Per rule: profile tags (with Domain/Private/Public view filters — default view
is **enabled rules only**), scope (protocol/ports/program), allow/block hit
counts, last-seen time, the applications observed hitting it, and **which
process is currently listening** on an inbound rule's ports. Collapsible bottom
panels list all active listening sockets and the unattributed events with the
WFP filter names they matched.

Checkboxes set the intended enabled-state; **Apply** runs on a background
thread and first writes a full policy backup to
`%ProgramData%\firebreak\backups\firewall-<stamp>.wfw` (restore with
`netsh advfirewall import <file>`) before committing via `Set-NetFirewallRule`
— nothing is applied if the backup fails.

## Caveats

- **Zero-hit enabled rules** are disable candidates — but only after the
  collection window has covered weekly/monthly-cadence activity (backup
  agents, license checks). Check "Collecting since" in the header.
- A **coverage-gap warning** means the log's oldest surviving record is past
  the checkpoint: log rollover, a cleared log, or a period with auditing
  disabled. Zero-hit conclusions are weaker across such a gap.
- **Attribution is per-boot.** Run Firebreak at least once per boot session
  for tight attribution. Unattributed events are normal — and for blocked
  traffic, expected (port scans and other unsolicited traffic match WFP's
  built-in default-block filters, which aren't firewall rules).
- Local audit policy can be reverted by **Group Policy** refresh. If event
  ingestion drops to zero unexpectedly, re-check with:
  `auditpol /get /subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}`

## Telemetry — off unless you turn it on

Firebreak can send one anonymous ping a day, so I know which systems to
support and which features earn their keep. It is **opt-in**: the window asks
once, nothing is sent until you answer, and a headless run never asks and
never sends.

It carries the OS and version, CPU architecture, which firewall backend is in
charge, the motherboard maker, Firebreak's version, a random ID that is
replaced every 90 days, and which of eight named features have been used.
It carries **nothing out of your firewall** — no rule names, addresses, ports,
hostnames, usernames, paths or serial numbers. Your IP is not in the message,
though the server sees one as any website does; it is truncated to a `/24`
before it is stored, and never logged in full.

Don't take this file's word for it:

```
firebreak --telemetry preview     # the exact JSON that would be sent
firebreak --telemetry status      # what is stored, and whether it is on
firebreak --telemetry off         # off, and erase the stored ID
```

**[TELEMETRY.md](TELEMETRY.md)** is the complete statement, field by field.
The collector is in this repository too, under [`server/`](server/) — you can
read what receives it as well as what sends it.

## What Firebreak is not

- Not a packet-capture or WFP callout driver — Windows already records
  everything needed; this only reads it.
- Not per-packet accounting: "Filtering Platform Connection" auditing is
  per-connection/flow. The per-packet subcategory ("Filtering Platform
  Packet Drop") is intentionally never enabled.
