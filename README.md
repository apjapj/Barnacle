<p align="center"><img src="assets/banner.png" alt="Barnacle" width="100%"></p>

# Barnacle

**Unofficial ClamAV-based antivirus, ransomware early warning and integrity watchdog for older
QNAP NAS models running QTS 4.x.**

QNAP has stopped updating many older models (QTS 4.3.x and 4.4.x), and the built-in antivirus
on those models is outdated. Barnacle brings a current ClamAV engine to them as a normal App
Center package, plus the checks QNAP's own Malware Remover and Security Counselor do, and
modern alerting (ntfy, Mattermost, e-mail, Home Assistant, Prometheus).

> Barnacle is an independent project. It is not affiliated with or endorsed by Cisco (ClamAV)
> or QNAP. ClamAV is a registered trademark of Cisco Systems, Inc. See [THIRD_PARTY.md](THIRD_PARTY.md).
> It comes with no warranty: see the [Disclaimer](#disclaimer) and keep backups.

## Features

- **Current ClamAV** (1.5.x) with `clamd`, `freshclam`, `clamscan`, scheduled weekly and monthly
  scans, quarantine with restore.
- **Extra signatures**: YARA Forge rules (including QNAP ransomware families) and SaneSecurity,
  each test-loaded before use.
- **Ransomware early warning**: canary files, ransom-note and encrypted-file detection, SMB
  delete/rename burst detection, optional automatic stop of file sharing.
- **Integrity watchdog**: AIDE plus QNAP-specific checks (`autorun.sh`, crontab, apps, users,
  listening ports, UPnP, CGI files), modelled on what QNAP Malware Remover checks.
- **Weekly security check-up** of QTS settings (UPnP, myQNAPcloud, SSH, SMB 1, admin account, NTP, ...).
- **Security advisories**: daily check of CISA's Known Exploited Vulnerabilities, QNAP's own CVEs
  (via NVD), QNAP's advisory feed and CERT/CC notes, with alerts for items that mention QTS or an
  app installed on the NAS. QTS's own PHP, Apache, OpenSSL, Samba and OpenSSH versions are matched
  against NVD, and end-of-life components are reported.
- **YARA with the full rule set**: ClamAV's YARA parser skips about a quarter of the YARA Forge
  rules; Barnacle also runs YARA 4.5 itself with all of them (plus your own rules) on new and changed
  files every 6 hours, on `/tmp` and `/dev/shm`, and over the scan paths after each scheduled scan.
- **Disk health**: SMART values of every disk (reallocated, pending and offline sectors, CRC
  errors, temperature), weekly short and staggered monthly long self-tests, and the RAID state,
  with alerts when a disk gets worse or an array degrades or rebuilds, and temperature and error
  graphs per disk (1 to 90 days) on the status page. Disks in standby are not woken. Each disk
  shows its bay number and serial, so you pull the right one.
- **Backups**: checks that the backup jobs of Hybrid Backup Sync still run, and alerts when the
  app is stopped or a scheduled job is overdue or failed. A backup that silently stopped is the one
  you find out about after ransomware.
- **Temperatures and fans**: the NAS system and CPU temperature and every system fan, with
  alerts on a stopped fan or overheating and history charts on the status page.
- **Raspberry Pi power**: under-voltage, throttling and CPU temperature from the Pi firmware,
  the most common cause of odd Pi crashes and corrupted SD cards (only where `vcgencmd` exists).
- **UPS**: battery charge, runtime, load and mains voltage of the UPS QTS uses, with alerts on
  power cuts, low battery, "replace battery" and short runtime.
- **Internet exposure check**: connections from the internet, router UPnP port forwards to the NAS,
  router UPnP itself, and (opt-in) Shodan's record of open ports. QNAP's advice is to keep the NAS
  off the internet; this tells you whether it is.
- **Self-monitoring**: restarts its own services, warns about stale signatures, missed scans,
  low disk, failed-login bursts, a wrong clock and lost internet connectivity, and checks
  its own files for tampering.
- **Alerts and monitoring**: QTS event log with per-category levels, ntfy, Mattermost, e-mail,
  Home Assistant, webhooks, healthchecks.io / Uptime Kuma, Prometheus, syslog, VirusTotal
  hash lookups, daily digest. See [docs/integrations.md](docs/integrations.md).
- **Status page** in App Center (QTS administrator login).

## Requirements

- QNAP NAS with an **x86_64** CPU and QTS 4.3 or later (tested on a TS-879U with QTS 4.3.6).
  ARM models are not supported yet.
- About 2 GB of RAM for `clamd` with all signatures, and about 1 GB of disk for the package and
  signature databases.
- Internet access from the NAS for signature updates.

## Install

1. Download `Barnacle_<version>.qpkg` from the [releases page](https://github.com/apjapj/Barnacle/releases).
2. In QTS: **App Center → ⚙ → Install Manually**, choose the file. Or over SSH:
   `sh Barnacle_<version>.qpkg`
3. The first start downloads the signature databases (about 400 MB) and records the integrity
   baseline. Open **Barnacle** in App Center for the status page.
4. Edit `/opt/barnacle/etc/barnacle.conf` (what to scan and when) and
   `/opt/barnacle/etc/notify.conf` (where alerts go), then `/opt/barnacle/barnacle.sh restart`.
5. Optional, for updates through App Center: **App Center → ⚙ → App Repository → Add**, name
   `Barnacle`, URL as shown at the bottom of Barnacle's status page, normally
   `http://127.0.0.1:58080/cgi-bin/qpkg/Barnacle/repo.cgi`. Then restart Barnacle once (it links
   itself to the repository) and use **Update** in the **Barnacle** store in App Center's sidebar.

   Why the local address: QTS 4.x cannot download from GitHub itself (its built-in `wget` only
   speaks old TLS versions). Barnacle relays the feed and the packages with its own modern curl and
   checks every package against the release's `SHA256SUMS` before App Center receives it.
   On QTS 5 the GitHub feed URL
   `https://raw.githubusercontent.com/apjapj/Barnacle/main/repo/barnacle.xml` can be used directly.

**Canary files**: Barnacle places two files named `!000-canary-do-not-touch-<id>.docx` and
`zzz-canary-do-not-touch-<id>.xlsx` in each scanned share (`<id>` is random per install). Leave them alone; touching them raises a
ransomware alarm. Remove them with `/opt/barnacle/barnacle.sh canary remove`, or set
`RANSOM_SCHEDULE=""` to turn the feature off.

## How it works

The official ClamAV Linux packages need glibc 2.34, and QTS 4.3.6 has 2.21. ClamAV 1.5 also
needs a recent Rust toolchain. So ClamAV (and AIDE) are compiled from source in an
**Alpine Linux (musl)** container, and the package ships its own musl loader and every shared
library it uses (`lib/`). Small wrapper scripts (`bin/`) start each tool through that loader, so
nothing depends on the QTS system libraries.

`/opt/barnacle` is a symlink to the package folder (for example
`/share/CACHEDEV1_DATA/.qpkg/Barnacle`), created when the service starts. It matches the paths
compiled into ClamAV.

## What runs on the NAS

| Part | What it does |
|---|---|
| `freshclam -d` | Updates signatures `FRESHCLAM_CHECKS` times a day (default 12 = every 2 h) |
| `clamd` | Scanning daemon (unix socket `/opt/barnacle/run/clamd.sock`), about 1.5 GB RAM |
| cron entries in `/etc/config/crontab` | Weekly scan (Sunday 02:30) and monthly scan (1st, 03:30). Only one runs at a time; the other waits |
| `sigs.sh` (cron, every 6 h) | Extra signatures: YARA Forge "core" YARA rules and SaneSecurity file-malware sets, each test-loaded before use |
| `guard.sh` (cron, daily 04:15) | QNAP integrity watchdog, an open-source stand-in for QNAP Malware Remover's checks |
| QTS System Event Log | All events, tagged `[Barnacle:<category>]`, at a level you choose per category |
| `canary.sh` (cron, every 2 min) | Ransomware early warning: canary files, ransom-note/extension search, SMB delete/rename bursts |
| `health.sh` (cron, every 15 min) | Self-repair, stale signatures, disk, missed jobs, failed logins, metrics, update check, Home Assistant sensor |
| `posture.sh` (cron, Monday 07:00) | Security check-up of QTS settings |
| `exposure.sh` (cron, daily 06:40; sampling every 15 min) | Internet exposure check |
| `yarascan.sh` (cron, every 6 hours; after scheduled scans) | YARA with the full rule set |
| `diskhealth.sh` (cron, hourly; self-tests Saturday 03:00 and nightly 01:30) | Disk health: SMART, self-tests, RAID |
| `ups.sh` (cron, every minute) | UPS state: power cuts, battery, runtime |
| `sysmon.sh` (cron, every 5 minutes) | System and CPU temperature, fans |
| `backup.sh` (cron, daily 08:10) | Backup jobs (Hybrid Backup Sync): stopped, overdue, failed |
| `notify.sh` | ntfy, Mattermost, e-mail, Home Assistant, webhook; dedupe, quiet hours, daily digest |
| Status page | App Center → Open, or `/cgi-bin/qpkg/Barnacle/index.cgi` (QTS admin login), plus `metrics.cgi` and `status.cgi` |
| `/usr/bin/clamscan`, `clamdscan`, `freshclam`, ... | Symlinks to the wrappers, recreated at each start |

QTS integration: install, start, stop and remove from **App Center**. Events appear under
**System Logs → System Event Logs** (app name *Barnacle*). Set a rule in **Notification Center**
on system errors to get email or push alerts for infections.

## Settings

`/opt/barnacle/etc/barnacle.conf`:

```sh
SCAN_PATHS="/share/Download"            # weekly tier, space separated, empty = off
SCAN_SCHEDULE="30 2 * * 0"              # cron format
SCAN_MONTHLY_PATHS=""                   # monthly tier
SCAN_MONTHLY_SCHEDULE="30 3 1 * *"
SCAN_ACTION="report"                    # or "move" to /opt/barnacle/quarantine
FRESHCLAM_CHECKS=12
CLAMD_ENABLE="yes"
```

Apply with `/opt/barnacle/barnacle.sh restart`. `clamd.conf` and `freshclam.conf` in the same folder
can be edited directly. They are created once and kept on upgrade, as are `db/` and `log/`.
`clamd.conf` skips `@Recycle`, `.@__thumb`, `@Recently-Snapshot` and `.qpkg`, and writes
temporary files to the data volume (QTS `/tmp` is only 64 MB).

## Extra signatures

`/opt/barnacle/etc/extra-sigs.conf` lists the sources (file name, URL, optional zip member):

- **YARA Forge core**: about 4,200 usable YARA rules (ClamAV skips the ~1,500 that use YARA
  features it does not support). Includes Florian Roth's signature-base and rules for QNAP
  ransomware (Qnapcrypt/eCh0raix) and the QNAP-targeting worm loader.
- **SaneSecurity**: `badmacro`, `malwarehash`, `rogue`, `shelter`, plus its whitelist and file
  types. The e-mail spam sets are left out.

A download only happens when the server copy is newer. Each new file is test-loaded with
`clamscan` and installed only if it loads, so a broken upstream file cannot stop clamd.
URLhaus is not included: its ClamAV feed was withdrawn (HTTP 410).

## Integrity watchdog (Malware Remover replacement)

Targets were taken from the paths inside QNAP Malware Remover's own modules, plus a few gaps
(SSH keys, start-up scripts, listening ports).

| Check | How |
|---|---|
| `/etc/config` `crontab`, `passwd`, `shadow`, `group`, `smb.conf`, `def_share.info`, `upnpc.conf`, `qpkg.conf`, `ssh/`, top-level `*.sh` scripts | AIDE, SHA-256 |
| `/home/httpd/cgi-bin` (authLogin.cgi etc.), web root scripts, Apache binaries | AIDE |
| `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/*bin`, `/etc/init.d`, `/etc/profile`, `ld.so.preload`, `/root/.profile` | AIDE |
| Start scripts of every installed app | AIDE |
| `autorun.sh` on the boot flash (mounted read-only to copy) and the Autorun setting | text diff |
| Cron table actually loaded (`crontab -l`) | text diff |
| Installed apps (name, version, enabled), users, listening ports, UPnP forwards | text diff |
| Programs running from `/tmp`, `/var/tmp`, `/dev/shm` or a deleted file; miner-like names | live, no baseline |

After Barnacle updates itself (for example through App Center), it asks you to confirm the
changes the update made to QTS's app list: a notice, and a banner on the status page with
**Accept update changes**. Until you confirm, the nightly check reports those changes as
information only, and still warns about anything else, including other apps' entries changing.

AIDE checks content, owner and permissions only: the QTS root file system is rebuilt in RAM at
every boot, so inode and time stamps change each boot.

After a firmware update, an app update or a change you made yourself, accept the new state:

```sh
/opt/barnacle/barnacle.sh integrity          # check now (report in /opt/barnacle/log/integrity-*.log)
/opt/barnacle/barnacle.sh integrity accept   # record the current state as the baseline
```

## Ransomware early warning

`canary.sh` checks every 2 minutes:

- **Canary files**: two decoy files in the root of each share in `CANARY_SHARES` (default: the
  weekly scan list), named to sort first and last (`!000-canary-do-not-touch.docx`,
  `zzz-canary-do-not-touch.xlsx`). Any change, rename or deletion is a critical alert.
- **Ransom notes and extensions**: every 10 minutes, files created since the last look with names
  used by NAS ransomware (DeadBolt, Qlocker, eCh0raix, AgeLocker, Checkmate) and common generic ones.
- **Connection log bursts**: a client deleting or renaming more than `CONNLOG_BURST_THRESHOLD`
  files within 5 minutes over SMB/AFP/FTP (from the QTS connection log).

`CANARY_ACTION="stop-sharing"` also stops SMB, AFP, NFS and FTP when an alarm fires (off by
default). Resume with `/opt/barnacle/barnacle.sh canary resume`; after a false alarm,
`canary rearm`.


A legitimate bulk move or delete (reorganising folders, a report job) looks the same as ransomware
to the burst check. For a one-off, run `barnacle.sh canary snooze 120` first (minutes); for a
machine that does this regularly, put its IP in `CONNLOG_TRUSTED_CLIENTS`. Neither turns the check
off: during a snooze, or from a trusted client, a burst is logged (`canary/trusted-bursts`) and
alerts only together with a tripped canary or new ransom-note names, which is what real
ransomware on that machine would also produce.

## Health, check-up and status page

- `health.sh` restarts clamd/freshclam if they died, warns about signatures older than
  `SIG_MAX_AGE_DAYS`, low disk, a full `/tmp`, missed weekly scans or integrity checks, and
  bursts of failed logins. It writes Prometheus metrics, pushes the Home Assistant sensor, pings
  heartbeats, and checks daily for a newer Barnacle release.
- `posture.sh` checks weekly: old firmware, UPnP, myQNAPcloud DDNS and Link, Telnet, SSH
  password login and port, the default `admin` account, HTTPS, SMB 1, FTP, Web Server, and
  failed logins over the week, end-of-life QTS components, internet exposure and router UPnP.
  Silence a finding with `POSTURE_IGNORE="<id> ..."`.
- The status page shows engine, scans, integrity, canaries, check-up, quarantine and recent
  events, with buttons for the common actions. It requires a QTS administrator session.

## Notifications and monitoring

See **[docs/integrations.md](docs/integrations.md)** for setup and curl test commands for
ntfy, Mattermost, e-mail, Home Assistant (webhook, REST, MQTT), generic webhooks,
healthchecks.io / Uptime Kuma, Prometheus / Grafana, remote syslog and VirusTotal.

## Alert levels

The QTS event log has three fixed levels, so each kind of event gets its own configurable level
in `barnacle.conf`, and a tag in the message text:

| Setting | Default | Event |
|---|---|---|
| `ALERT_CANARY` | critical | ransomware canary or indicators |
| `ALERT_VIRUS` | error | infected file |
| `ALERT_PROCESS` | error | suspicious process |
| `ALERT_SERVICE_ERROR` | error | clamd failed to start |
| `ALERT_INTEGRITY` | warning | file or state changed since baseline |
| `ALERT_UPDATE_FAILED` | warning | signature download failed |
| `ALERT_SCAN_ERROR` | warning | scan could not finish |
| `ALERT_SCAN`, `ALERT_SIGS`, `ALERT_INTEGRITY_OK`, `ALERT_SERVICE` | info | routine events |

Values: `critical`, `error`, `warning`, `info` or `off` (QTS logs critical as error; channels can use it) (written only to `/opt/barnacle/log/barnacle.log`).
In Notification Center, a rule on keyword `[Barnacle:virus]` or `[Barnacle:process]` can send
email or push for only those.

## Commands (on the NAS)

```sh
/opt/barnacle/barnacle.sh status
/opt/barnacle/barnacle.sh update            # official + extra signatures now
/opt/barnacle/barnacle.sh sigs              # extra signatures only
/opt/barnacle/barnacle.sh scan /share/Docs  # scan now (report in /opt/barnacle/log/scan-*.log, last 30 kept)
/opt/barnacle/barnacle.sh scan             # run the weekly tier now
/opt/barnacle/barnacle.sh scan --monthly   # run the monthly tier now
/opt/barnacle/barnacle.sh notify test       # test all notification channels
/opt/barnacle/barnacle.sh canary status     # deploy | check | rearm | resume | remove
/opt/barnacle/barnacle.sh health            # health checks + summary now
/opt/barnacle/barnacle.sh posture           # security check-up now
/opt/barnacle/barnacle.sh quarantine list   # release <id> | delete <id>
/opt/barnacle/barnacle.sh advisories        # QNAP security advisories relevant to this NAS
/opt/barnacle/barnacle.sh advisories components   # QTS's PHP, Apache, OpenSSL, Samba, OpenSSH, kernel
/opt/barnacle/barnacle.sh exposure          # is the NAS reachable from the internet? (report)
/opt/barnacle/barnacle.sh yara              # YARA matches (yara check / yara full [paths] to scan now)
/opt/barnacle/barnacle.sh disks             # disk health table and RAID state
/opt/barnacle/barnacle.sh ups               # UPS battery, runtime and load
/opt/barnacle/barnacle.sh backup            # backup jobs and their last good run
/opt/barnacle/barnacle.sh power             # Raspberry Pi under-voltage and throttling
/opt/barnacle/barnacle.sh system            # NAS temperatures and fans
/opt/barnacle/barnacle.sh disks test short  # start a short self-test on every disk
clamdscan --fdpass /some/file
```

## Security notes

Barnacle was reviewed by an independent code audit; the findings were fixed in 0.1.3 and 0.1.4.
Some limits come from QTS itself and are worth knowing:

- **Everything runs as root.** On QTS the `admin` account is uid 0, so `clamd` and all of
  Barnacle's scripts run with full rights, and ClamAV parses untrusted files (archives, PDFs,
  Office documents) as root. A bug in a ClamAV parser could therefore give root access. Keep
  Barnacle updated: each release bundles the current ClamAV, curl and OpenSSL.
- **Keep `SCAN_ACTION="report"` (the default).** With `move`, ClamAV moves detected files into
  quarantine by path. Someone who can write to a share could swap a folder for a link between
  the detection and the move, and get a different file moved. Report-only avoids that.
- **`CANARY_ACTION="stop-sharing"`** stops SMB, AFP, NFS and FTP only when a client's
  delete/rename burst (from the QTS connection log) is seen together with another kind of
  ransomware evidence (a changed canary, or new ransom-note names) within 30 minutes. Anything
  less raises the alert but leaves sharing on, so one user cannot switch sharing off for everyone.
- **Quarantine restore** puts a file back only into the same scanned share it came from, checked
  again at restore time; files whose origin cannot be established safely must be restored by hand.
- **Status data is protected.** The status page needs a QTS administrator login; `metrics.cgi`
  and `status.cgi` need the `METRICS_TOKEN` generated at install (or an administrator login).
  QTS's web server does not pass the `Authorization` header to apps, so the token goes in the
  URL: use HTTPS.
- **Barnacle watches itself.** Its own scripts, binaries, web pages and settings are fingerprinted
  and checked every 15 minutes, in addition to the AIDE checks of the system.
- **Third-party allow-lists are off.** Signature allow-lists (`.ign2`, `.fp`) can silence any
  detection, so extra-signature allow-lists are only loaded with `EXTRA_SIGS_ALLOW_WHITELISTS=yes`.
- **VirusTotal** (optional) receives only SHA-256 hashes of detected files, never the files.

Report security problems privately via GitHub's "Report a vulnerability" (Security tab) rather
than in a public issue.

## Security advisories

`advisories.sh` runs daily (`ADVISORY_SCHEDULE`, default 06:20) and reads these public sources,
no API keys needed:

| Source | What | Alert |
|---|---|---|
| CISA Known Exploited Vulnerabilities | QNAP flaws that are actively exploited | error |
| NVD, CVEs published by QNAP | advisories that mention QTS or an app installed on this NAS | warning (error if critical) |
| QNAP security advisory feed (QSA) | QNAP advisories naming QTS, "multiple QNAP products" or an installed app, including flaws in components QNAP ships (for example PHP2Shell, QSA-26-18) | warning (error if QNAP rates it Critical) |
| NVD, by component version | HIGH/CRITICAL CVEs for the exact versions of QTS's own PHP, Apache, OpenSSL, Samba and OpenSSH on this NAS | warning (error if critical) |
| CERT/CC Vulnerability Notes | notes that mention QNAP or QTS | warning |

Each source records what is already published on its first run and sends one summary. An alert
means "this concerns something you run, check whether it applies". Version matching uses NVD's
data, so a CVE in an Apache or PHP module QTS does not use can still show up. When the exposure
check finds the NAS reachable from the internet, advisory alerts say so.

QTS 4.x ships PHP 5.6, OpenSSL 1.0.2 and Samba 4.4, which upstream stopped fixing years ago, and
QNAP does not update them on QTS 4.x. The check-up lists such end-of-life components. The only
real protection is keeping the NAS off the internet.

```sh
/opt/barnacle/barnacle.sh advisories components   # versions and end-of-life status
```

## YARA

ClamAV loads YARA rules itself but only those its own parser understands; on QTS 4.3.6 it skips
about 1,500 of YARA Forge's core rules (the clamd log says so at every start). `yarascan.sh` runs
the bundled YARA 4.5 with the complete set (compiled once after every signature update) and any
rules you put in `/opt/barnacle/etc/yara/*.yar`:

- every 6 hours (`YARA_SCHEDULE`): files created or changed since the last run in the scan paths
  and app folders (`.qpkg`), plus everything in `/tmp`, `/dev/shm` and `/var/tmp`
- after each scheduled weekly/monthly scan (`YARA_WITH_SCAN`): every file in those paths
- files over `YARA_MAX_MB` (64) are skipped; Barnacle's own folder and snapshot/recycle folders too

A match raises a `yara` warning (at most 10 per run, then a summary) and is listed on the status
page; files are never moved, because YARA rules describe what a file looks like and some match
legitimate tools. After checking a false positive, add the rule name to `YARA_IGNORE_RULES`.

## Disk health

`diskhealth.sh` reads every internal disk with a current `smartctl` (smartmontools 7.5, with its
drive database) once an hour (`DISK_SCHEDULE`), and `/proc/mdstat` for the RAID arrays. Disks in
standby are skipped, not woken. The first reading of each disk is its baseline; after that an
alert is sent only when something changes:

| Change | Alert |
|---|---|
| SMART overall health FAILED, an attribute below its threshold, NVMe critical warning | `disk-failing` (error) |
| Pending or offline-uncorrectable sectors grow; a self-test fails | `disk-failing` (error) |
| Reallocated sectors or uncorrectable errors grow; new SMART error log entries | `disk-warning` (warning) |
| Interface CRC errors grow (usually the tray contact, cable or backplane) | `disk-warning` (warning) |
| Temperature above `DISK_TEMP_MAX` (50 C; NVMe 70 C) | `disk-warning` (warning) |
| A disk seen before is gone | `disk-warning` (warning) |
| A RAID array becomes degraded, or a member is marked failed | `raid` (error) |
| A RAID rebuild, resync or QTS's periodic consistency check starts or finishes | `raid-rebuild` (info) |

Self-tests: a short test on every disk every Saturday at 03:00 (`DISK_SHORT_TEST`), and a long
test on one disk per night (`DISK_LONG_TEST`), always the one whose last long test is oldest and
only if older than `DISK_LONG_DAYS` (30). So each disk gets a long test about once a month, never
two at a time, and none during a RAID rebuild. A long test on a 16 TB disk takes a day or more and
slows that disk a little meanwhile. Results are read by the next hourly check.

NVMe disks are read (temperature, wear, spare, media errors, critical warning), but their
self-test log is not parsed yet. An attribute whose WHEN_FAILED says `In_the_past` (for example
one hot day) is not treated as failing; only `FAILING_NOW` is.

Each reading is kept for 90 days; the status page draws temperature graphs for all disks (1, 7,
30 or 90 days) and, when any of them is not zero, graphs of reallocated, pending, offline and CRC
counts. Prometheus users get the same per-disk values as metrics.

The status page shows a row per disk (health, temperature, age, sector counts, last self-test)
and the arrays. `smartctl` is also linked to `/usr/bin/smartctl` for your own use; SATA disks on
QNAP controllers need `-d sat`.

Each disk shows its **bay** (from QTS's `/etc/enclosure_*.conf`; disks in an expansion unit show
as `expansion N bay M`) and its serial, which is printed on the disk label. The kernel name
(`sda`) does not follow the bay order, so replace by bay and check the serial.

## Backups

`backup.sh` reads QNAP Hybrid Backup Sync (HBS 3) once a day (`BACKUP_SCHEDULE`): its jobs, their
schedules and the result of each run. It reads a copy of HBS's job databases with HBS's own
Python, only names, schedules and results (never passwords or cloud credentials), and never
writes to HBS. It alerts (category `backup`, error) when HBS is stopped while it has scheduled or
continuous jobs, and when a scheduled job has not finished successfully for too long: daily jobs
`BACKUP_MAX_AGE_DAYS` (default 3), weekly jobs 15 days, monthly 63. A failed run in the last 30
days is a warning; a run you stopped yourself is not. Manual and continuous jobs have no age
limit. The alert repeats weekly while the problem lasts. `barnacle.sh backup` prints the jobs;
the status page has a Backups row and card.

This only tells you that backups run, not that they can be restored: test a restore now and then,
and keep one copy offline.

## Temperatures and fans

`sysmon.sh` reads QTS's own sensors (`getsysinfo`) every 5 minutes (`SYSMON_SCHEDULE`): system
and CPU temperature and the speed of every system fan. A fan below `SYS_FAN_MIN_RPM` (default 500)
on two readings in a row raises an error (category `fan`): in a rackmount a dead fan heats the
disks within hours. The system temperature above `SYS_TEMP_MAX` (55 C) or the CPU above
`CPU_TEMP_MAX` (85 C) is a warning (`sys-temp`); it clears 3 degrees below the limit. The status
page shows a System row and a card with temperature and fan charts (1 to 90 days);
`barnacle.sh system` prints the readings. The redundant power supplies of -RP models are not
covered: QTS has no command that reports them.

## Raspberry Pi power

`power.sh` reads the Pi firmware's throttle record (`vcgencmd get_throttled`) every 5 minutes
(`POWER_SCHEDULE`, set up only where `vcgencmd` exists). It alerts at once when under-voltage is
happening now (category `power`, error: the supply or cable cannot hold 5 V, which corrupts SD
cards), once per boot when under-voltage or heat throttling happened since the last reboot
(`power-warning`), while the soft temperature limit is active, and when things are back to
normal (`power-ok`). The flags since boot stay set until a reboot, so Barnacle remembers which
it has reported for the current boot. `barnacle.sh power` prints the flags and the CPU
temperature. Ported from WattPulse's reader.

## UPS

`ups.sh` reads the UPS that QTS is set up for (Control Panel > Hardware > Power > UPS), every
minute, with NUT's `upsc`: the same source QTS uses, for USB UPSes and for a NAS that is a
network UPS client. It alerts when the NAS goes on battery and when power comes back, when the
battery is low, when the UPS asks for a battery replacement (repeated weekly while it lasts), on
overload, and when a full battery lasts less than `UPS_RUNTIME_MIN` minutes (default 5). QTS still
decides when to shut down. `barnacle.sh ups` prints the readings; the status page has a UPS card.

## Internet exposure

QNAP recommends that a NAS is never reachable directly from the internet. `exposure.sh` checks
whether it is, daily (`EXPOSURE_SCHEDULE`, default 06:40), and samples connections every 15 min:

| Check | How | Finding |
|---|---|---|
| Connections from the internet | connection tracking table and live connections: a public address connected to a port the NAS listens on | `exposure-inbound` (error) |
| Logins from the internet | QTS connection log, last 7 days | `exposure-logins` (error) |
| Router UPnP port forwards | asks the router (UPnP IGD, QTS's own `upnpc`) for its port mappings and lists those pointing at the NAS | `exposure-upnp` (error) |
| Router UPnP on | the router answered UPnP at all: any LAN device can open ports | `router-upnp` (check-up) |
| Internet lookup (opt-in) | `EXPOSURE_LOOKUP="yes"`: Shodan InternetDB's record of open ports on your public IP. This sends the IP to Shodan (and to api.ipify.org when the router does not report it) | `exposure-lookup` (error) |
| Risky listeners | services on all addresses that should never be forwarded (VNC, Docker API, Download Station, Plex, SMB, ...) | `services` (report only) |

Addresses inside the NAS's own networks (including LAN clients using global IPv6 addresses) are
not counted as internet. A DMZ or manual port forward cannot be read from the router, but once anyone on the internet
connects (and scanners do within hours) it shows up as an inbound connection. The alert repeats
when the findings change, or weekly while they stay. Category `exposure-ok` reports the all-clear.

What to do: remove port forwards and DMZ entries for the NAS, turn off UPnP in QTS (myQNAPcloud >
Auto Router Configuration), in apps such as Download Station, and on the router; turn off
myQNAPcloud Link and DDNS; for remote access use a VPN on the router.

```sh
/opt/barnacle/barnacle.sh exposure check    # run now
/opt/barnacle/barnacle.sh exposure report   # last report
```

```sh
/opt/barnacle/barnacle.sh advisories          # list the relevant items
/opt/barnacle/barnacle.sh advisories check    # fetch now
```

## Choosing what to scan

Scan the shares where files arrive from computers or the internet (downloads, home folders,
public and upload shares, documents, web roots) weekly; lower-risk shares that still get new
files monthly. Skip large media libraries, live database and container folders, and backup
images: they are slow to scan, rarely carry malware, and backups are scanned at their source.

QNAP Malware Remover can stay installed while QNAP still updates it for your model; Barnacle
covers the same areas without it.

## Tests

```bash
sh tests/run-tests.sh          # all tests; sh tests/run-tests.sh ups runs only tests/t-ups.sh
```

The tests need no NAS and no root: the scripts run from `qpkg/shared` with fake QTS and NUT
commands (`tests/fake-bin`) and fixtures (`tests/fixtures`). They cover the UPS states and alerts,
the backup check (including that no passwords are read), the ransomware burst rules, disk bays,
the value sanitizer behind the status page, and static checks for QTS's bash 3.2. GitHub Actions
runs them on every push with dash and with bash 3.2 as `/bin/sh`, plus shellcheck.

## Building from source

Needs Docker on the build machine and SSH access to a QNAP with **QDK** installed (QDK provides
`qbuild`, which makes the `.qpkg`):

```sh
QNAP_HOST=admin@my-nas.example.com ./make-qpkg.sh          # newest ClamAV on clamav.net
QNAP_HOST=admin@my-nas.example.com ./make-qpkg.sh 1.4.7    # a specific one (1.4.x is the LTS line)
```

This builds ClamAV and AIDE in Docker (`build/`), stages the package (`qpkg/`), runs `qbuild` on
the NAS in a temporary folder, and copies `out/Barnacle_<version>.qpkg` back. The Barnacle
version is in `BARNACLE_VERSION`.

Signatures update on their own. The ClamAV engine itself is updated by installing a newer
Barnacle release; the status page and an alert tell you when one is out.

## Not included

On-access scanning (`clamonacc`, needs fanotify, which QTS 4.x kernels do not support reliably)
and the mail milter.

## Layout

- `build/` – Alpine build image (also builds AIDE) and the in-container build script
- `qpkg/` – QDK project: `qpkg.cfg`, `package_routines`, icons, and in `shared/`: `barnacle.sh`
  (service and commands), `sigs.sh`, `guard.sh`, `canary.sh`, `health.sh`, `posture.sh`,
  `notify.sh`, `lib.sh`, `web/` (status page, metrics, JSON), `defaults/` (config templates)
- `make-qpkg.sh` – build, package, and fetch the `.qpkg`
- `docs/integrations.md` – alerting and monitoring setup with curl examples

## Disclaimer

Barnacle is provided **as is, without any warranty**, under the terms of the GPL-2.0 licence
(see sections 11 and 12 of [LICENSE](LICENSE)). The authors and contributors are **not liable
for any damage or loss** arising from its use, including data loss, downtime, missed detections,
false positives, files moved to quarantine, or file sharing being stopped by the ransomware
protection.

In plain words:
- No antivirus or monitoring tool catches everything. Barnacle adds protection to an old NAS;
  it does not make an unpatched NAS safe to expose to the internet.
- **Keep independent backups** (ideally offline or off-site) and test restoring them.
- Try new versions and settings on data you can afford to lose first, especially
  `SCAN_ACTION="move"` and `CANARY_ACTION="stop-sharing"`.
- Barnacle runs as root on your NAS. Install it only if you are comfortable with that, and only
  from this repository's releases (check `SHA256SUMS`).

## Thank you, ClamAV team

Barnacle exists because of [ClamAV](https://www.clamav.net/). A heartfelt thank you to the
ClamAV developers at Cisco Talos and to the many community contributors who have built,
maintained and shared this open-source antivirus engine for more than two decades. Your work
brings free, dependable malware protection to Linux, BSD, macOS, Windows and countless servers,
mail gateways and appliances, and the signature updates you publish every day keep millions of
systems safer. Keeping ClamAV open, portable and up to date, release after release, is what made
it possible to give older QNAP machines a current engine again. Thank you!

If Barnacle helps you, please consider supporting ClamAV too: report missed detections and
false positives through the [ClamAV reporting pages](https://www.clamav.net/reports/malware),
and contribute on [GitHub](https://github.com/Cisco-Talos/clamav).

## Licence

GPL-2.0 (see [LICENSE](LICENSE)). Bundled components keep their own licences, see
[THIRD_PARTY.md](THIRD_PARTY.md).
