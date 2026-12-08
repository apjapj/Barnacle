# Barnacle: alerting and monitoring integrations

Everything here runs on the NAS itself with the bundled `curl` (8.x, with TLS, SMTP and MQTT).
Channel settings live in `/opt/barnacle/etc/notify.conf` (admin-only, holds secrets). Behaviour
settings live in `/opt/barnacle/etc/barnacle.conf`.

- [How alerts flow](#how-alerts-flow)
- [ntfy](#ntfy)
- [Mattermost](#mattermost)
- [E-mail](#e-mail)
- [Home Assistant](#home-assistant) (webhook, REST state sensor, REST polling, MQTT)
- [Generic webhook](#generic-webhook-n8n-node-red-)
- [Heartbeats: healthchecks.io and Uptime Kuma](#heartbeats-healthchecksio-and-uptime-kuma)
- [Prometheus and Grafana](#prometheus-and-grafana)
- [Remote syslog](#remote-syslog)
- [VirusTotal](#virustotal)
- [Status page and JSON](#status-page-and-json)
- [Event reference](#event-reference)

## How alerts flow

Every event is raised by `alert <category> <message>` (in `lib.sh`) and goes to:

1. **QTS System Event Log** as Information, Warning or Error, tagged `[Barnacle:<category>]`
   (QTS has no fourth level: *critical* is logged as Error).
2. **`/opt/barnacle/log/barnacle.log`**, always, including events set to `off`.
3. **Remote syslog**, if `SYSLOG_HOST` is set.
4. **Notification channels** (`notify.sh`), each with its own minimum level.

Levels: `info` < `warning` < `error` < `critical`. The level of each category is set with
`ALERT_<CATEGORY>` in `barnacle.conf` (see the [event reference](#event-reference)).

Noise control (in `notify.conf`):

| Setting | Effect |
|---|---|
| `NOTIFY_DEDUP_MINUTES=60` | The same alert (ignoring numbers) is not re-sent within this time. Critical alerts are never held back. |
| `NOTIFY_QUIET_HOURS="23:00-07:00"` | Alerts below `NOTIFY_QUIET_MIN_LEVEL` (default `error`) are held and included in the next digest. |
| `DIGEST` / `DIGEST_CHANNELS` | Daily or weekly summary (default: daily 07:30 to e-mail). |

Test all channels, or one:

```sh
/opt/barnacle/barnacle.sh notify test
/opt/barnacle/barnacle.sh notify test ntfy
/opt/barnacle/barnacle.sh notify digest daily      # send a summary now
/opt/barnacle/barnacle.sh event virus "manual test alert"   # a real alert through every path
```

Failures are written to `/opt/barnacle/log/barnacle.log` (`notify <channel> failed (<code>)`).

---

## ntfy

Works with [ntfy.sh](https://ntfy.sh) or a self-hosted server. Use an unguessable topic name
on the public server, or an access token on your own.

```sh
NTFY_URL="https://ntfy.example.com/nas-alerts"
NTFY_TOKEN="tk_xxxxxxxxxxxxxxxxxxxxxxxxxxxxx"   # optional
NTFY_MIN_LEVEL="warning"
NTFY_CLICK_URL="https://mynas.example.com:4443/cgi-bin/qpkg/Barnacle/index.cgi"
```

Priority follows the level: critical 5 (urgent), error 4, warning 3, info 2.

Test from any machine:

```sh
curl -H "Title: mynas: Barnacle warning (test)" \
     -H "Priority: 3" -H "Tags: shield,test" \
     -H "Authorization: Bearer $NTFY_TOKEN" \
     -d "Test message" https://ntfy.example.com/nas-alerts
```

Subscribe in the ntfy app to the same topic. Tip: a second topic with
`NTFY_MIN_LEVEL=critical` on a phone set to override Do Not Disturb works well for ransomware.

---

## Mattermost

Create an incoming webhook: **Main Menu → Integrations → Incoming Webhooks → Add**. Allow
the channel override if you want to set `MATTERMOST_CHANNEL`.

```sh
MATTERMOST_WEBHOOK="https://mattermost.example.com/hooks/abcd1234efgh5678"
MATTERMOST_CHANNEL="nas-alerts"     # optional
MATTERMOST_USERNAME="Barnacle"
MATTERMOST_MIN_LEVEL="warning"
```

Messages are sent as attachments coloured by level (red error/critical, amber warning, blue info).

Test:

```sh
curl -H 'Content-Type: application/json' \
     -d '{"username":"Barnacle","attachments":[{"color":"#e8a400","title":"⚠️ mynas: Barnacle warning (test)","text":"Test message"}]}' \
     https://mattermost.example.com/hooks/abcd1234efgh5678
```

Slack-compatible webhooks (Slack, Rocket.Chat) accept the same payload.

---

## E-mail

Sent directly over SMTP with curl, independent of the QTS mail settings.

```sh
# Implicit TLS (port 465)
EMAIL_SMTP_URL="smtps://smtp.gmail.com:465"
# or STARTTLS (port 587):  EMAIL_SMTP_URL="smtp://mail.example.com:587"
EMAIL_USER="nas@example.com"
EMAIL_PASS="app-password"
EMAIL_FROM="nas@example.com"
EMAIL_TO="you@example.com,admin@example.com"
EMAIL_MIN_LEVEL="error"
EMAIL_STARTTLS="yes"       # "no" only for a trusted local relay without TLS
DIGEST_CHANNELS="email"
```

For Gmail use an [app password](https://myaccount.google.com/apppasswords).

Test from any machine:

```sh
cat > /tmp/mail.txt <<'EOF'
From: nas@example.com
To: you@example.com
Subject: [mynas] Barnacle test

Test message
EOF
# SMTP_PASS=...   (set in your shell first)
curl --ssl-reqd --url "smtps://smtp.gmail.com:465" \
     --user "nas@example.com:$SMTP_PASS" \
     --mail-from nas@example.com --mail-rcpt you@example.com \
     -T /tmp/mail.txt
```

---

## Home Assistant

Four ways in, which can be combined:

| Method | Direction | Use for |
|---|---|---|
| Webhook (`HA_WEBHOOK_URL`) | NAS → HA, per event | Automations: notify phone, flash lights, ... |
| REST state (`HA_URL` + `HA_TOKEN`) | NAS → HA, every 15 min | `sensor.barnacle_<host>` with status and attributes |
| REST polling of `status.cgi` | HA → NAS | Sensors without giving the NAS an HA token |
| MQTT (`HA_MQTT_URL`) | NAS → broker, per event | If you already route everything through MQTT |

### 1. Webhook (events)

```sh
HA_WEBHOOK_URL="http://homeassistant.example.com:8123/api/webhook/barnacle-mynas"
HA_MIN_LEVEL="warning"
```

Payload:

```json
{"host":"mynas","level":"error","category":"virus","message":"...","time":"2026-12-03T14:00:00+0000"}
```

Automation (`automations.yaml`):

```yaml
- alias: "NAS: Barnacle alert"
  trigger:
    - platform: webhook
      webhook_id: barnacle-mynas
      allowed_methods: [POST]
      local_only: true
  condition:
    - condition: template
      value_template: "{{ trigger.json.level in ['error', 'critical'] }}"
  action:
    - service: notify.mobile_app_your_phone
      data:
        title: "{{ trigger.json.host }}: {{ trigger.json.category }} ({{ trigger.json.level }})"
        message: "{{ trigger.json.message }}"
        data:
          push:
            interruption-level: "{{ 'critical' if trigger.json.level == 'critical' else 'active' }}"
```

Test:

```sh
curl -H 'Content-Type: application/json' \
     -d '{"host":"mynas","level":"error","category":"test","message":"Test message"}' \
     http://homeassistant.example.com:8123/api/webhook/barnacle-mynas
```

### 2. REST state sensor (pushed by the NAS)

Create a long-lived access token (**Profile → Security → Long-lived access tokens**):

```sh
HA_URL="http://homeassistant.example.com:8123"
HA_TOKEN="eyJhbGciOi..."
```

Every 15 minutes the NAS sets `sensor.barnacle_mynas`. State: `ok`, `degraded`, `changed`, `disk` (a disk failing or RAID degraded),
`alert` or `ransomware`. Attributes: `clamd_up`, `db_daily_version`, `db_age_hours`,
`last_weekly_scan`, `weekly_infected`, `integrity_changes`, `canary_tripped`,
`posture_findings`, `internet_exposed` (1/0/-1), `advisories_critical`, `login_failures_24h`,
`errors_24h`, `update_available`, `yara_hits_30d`, `disks_failing`, `disks_warning`, `raid_degraded`, `disk_temp_max`, `system_state` (ok, fan, hot), `system_temp`, `fan_min_rpm`, `power_state` (ok, undervoltage, thermal, unreadable, none), `backup_state` (ok, warning, error, unreadable, none), `backup_oldest_ok_days`, `ups_state` (ok, battery, onbattery, lowbattery, lost, none), `ups_charge`, `ups_runtime_min`.

States set this way do not survive an HA restart, but they come back within 15 minutes.

Test:

```sh
# HA_TOKEN=...   (your long-lived access token)
curl -H "Authorization: Bearer $HA_TOKEN" -H 'Content-Type: application/json' \
     -d '{"state":"ok","attributes":{"friendly_name":"Barnacle mynas"}}' \
     http://homeassistant.example.com:8123/api/states/sensor.barnacle_mynas
```

### 3. REST polling (HA reads the NAS)

`configuration.yaml`:

```yaml
rest:
  - resource: !secret barnacle_status_url   # https://mynas.example.com:4443/cgi-bin/qpkg/Barnacle/status.cgi?token=<METRICS_TOKEN>
    verify_ssl: false          # QTS self-signed certificate
    scan_interval: 300
    sensor:
      - name: "NAS signatures age"
        value_template: "{{ (value_json.db_age_seconds / 3600) | round(1) }}"
        unit_of_measurement: "h"
      - name: "NAS integrity changes"
        value_template: "{{ value_json.integrity_changes + value_json.integrity_state_changes }}"
      - name: "NAS failed logins 24h"
        value_template: "{{ value_json.login_failures_24h }}"
    binary_sensor:
      - name: "NAS ransomware canary"
        device_class: problem
        value_template: "{{ value_json.canary_tripped == 1 }}"
      - name: "NAS clamd"
        device_class: running
        value_template: "{{ value_json.clamd_up == 1 }}"
```

### 4. MQTT

curl publishes one message per event (QoS 0, not retained):

```sh
HA_MQTT_URL="mqtt://mqtt.example.com:1883/barnacle/mynas/event"
HA_MQTT_USER="nas"
HA_MQTT_PASS="secret"
```

```yaml
mqtt:
  sensor:
    - name: "NAS last Barnacle event"
      state_topic: "barnacle/mynas/event"
      value_template: "{{ value_json.category }}: {{ value_json.level }}"
      json_attributes_topic: "barnacle/mynas/event"
```

Test:

```sh
curl -u "nas:$MQTT_PASS" -d '{"host":"mynas","level":"info","category":"test","message":"hi"}' \
     mqtt://mqtt.example.com:1883/barnacle/mynas/event
```

---

## Generic webhook (n8n, Node-RED, ...)

```sh
WEBHOOK_URL="https://n8n.example.com/webhook/barnacle"
WEBHOOK_AUTH_HEADER="Authorization: Bearer xyz"
WEBHOOK_MIN_LEVEL="warning"
```

Same JSON body as the Home Assistant webhook. Test:

```sh
curl -H 'Content-Type: application/json' -H "Authorization: Bearer $WEBHOOK_TOKEN" \
     -d '{"host":"mynas","level":"warning","category":"test","message":"Test"}' \
     https://n8n.example.com/webhook/barnacle
```

---

## Heartbeats: healthchecks.io and Uptime Kuma

Heartbeats catch what the NAS cannot report itself: cron stopped, the NAS is off, a job hangs.
Create one check per job with a matching period and grace time:

| Setting | Job | Period | Suggested grace |
|---|---|---|---|
| `HEARTBEAT_URL_HEALTH` | health checks | 15 min | 15 min |
| `HEARTBEAT_URL_CANARY` | ransomware canary | 2 min | 10 min |
| `HEARTBEAT_URL_SIGS` | extra signatures | 6 h | 2 h |
| `HEARTBEAT_URL_INTEGRITY` | integrity check | 1 day | 2 h |
| `HEARTBEAT_URL_SCAN` | weekly scan | 7 days | 1 day |
| `HEARTBEAT_URL_ADVISORIES` | advisory check | 1 day | 2 h |

**healthchecks.io** (or self-hosted Healthchecks), `HEARTBEAT_STYLE="healthchecks"`:
the NAS calls `<url>/start`, `<url>` on success and `<url>/fail` on failure.

```sh
HEARTBEAT_STYLE="healthchecks"
HEARTBEAT_URL_HEALTH="https://hc-ping.com/your-uuid"
```

```sh
curl -fsS -m 10 --retry 3 https://hc-ping.com/your-uuid          # success
curl -fsS -m 10 --retry 3 https://hc-ping.com/your-uuid/fail     # failure
```

**Uptime Kuma**, `HEARTBEAT_STYLE="uptimekuma"`: add a *Push* monitor and paste its URL
without the query string. The NAS adds `?status=up|down&msg=...`.

```sh
HEARTBEAT_STYLE="uptimekuma"
HEARTBEAT_URL_HEALTH="https://kuma.example.com/api/push/AbCdEf123"
```

```sh
curl -fsS "https://kuma.example.com/api/push/AbCdEf123?status=up&msg=OK"
```

Uptime Kuma can also watch `status.cgi` with a *HTTP(s) - Keyword* monitor, for example
keyword `"canary_tripped":0`.

---

## Prometheus and Grafana

`/cgi-bin/qpkg/Barnacle/metrics.cgi` serves Prometheus text format (refreshed every 15 min by
the health job). It needs the `METRICS_TOKEN` from `notify.conf` (generated at first start;
`grep METRICS_TOKEN /opt/barnacle/etc/notify.conf` shows it) or a QTS admin session.

```sh
curl -sk "https://mynas.example.com:4443/cgi-bin/qpkg/Barnacle/metrics.cgi?token=$METRICS_TOKEN"
```

Scrape config:

```yaml
scrape_configs:
  - job_name: barnacle
    scrape_interval: 5m
    scheme: https
    tls_config: { insecure_skip_verify: true }   # QTS self-signed certificate
    metrics_path: /cgi-bin/qpkg/Barnacle/metrics.cgi
    params: { token: ["<METRICS_TOKEN>"] }
    static_configs:
      - targets: ["mynas.example.com:4443"]
```

Or let the NAS push to a Pushgateway every 15 minutes: `PUSHGATEWAY_URL="http://pushgateway.example.com:9091"`.

Metrics (all labelled `host`):

| Metric | Meaning |
|---|---|
| `barnacle_clamd_up`, `barnacle_freshclam_up` | 1 if running |
| `barnacle_db_age_seconds`, `barnacle_db_daily_version`, `barnacle_db_signatures` | official signatures |
| `barnacle_extra_sigs_age_seconds` | YARA Forge rules age (-1 missing) |
| `barnacle_scan_last_timestamp{tier}`, `_scan_infected{tier}`, `_scan_files{tier}`, `_scan_duration_seconds{tier}` | per tier: weekly, monthly, manual |
| `barnacle_integrity_last_timestamp`, `_integrity_file_changes`, `_integrity_state_changes` | watchdog |
| `barnacle_canary_tripped`, `barnacle_canary_files` | ransomware canaries |
| `barnacle_quarantine_files`, `barnacle_disk_free_bytes`, `barnacle_clamd_rss_bytes` | housekeeping |
| `barnacle_advisories_relevant`, `barnacle_advisories_exploited`, `barnacle_advisories_critical` | advisories (90 days) / exploited (KEV) / critical or exploited |
| `barnacle_yara_rules`, `barnacle_yara_hits_30d` | YARA rules in use, matches in 30 days |
| `barnacle_disks_total`, `barnacle_disks_warning`, `barnacle_disks_failing`, `barnacle_raid_degraded`, `barnacle_raid_rebuilding` | disk health and RAID |
| `barnacle_system_ok`, `barnacle_system_temperature_celsius`, `barnacle_cpu_temperature_celsius`, `barnacle_fan_min_rpm` | NAS temperatures and fans |
| `barnacle_power_ok`, `barnacle_power_undervoltage_now`, `barnacle_power_undervoltage_since_boot`, `barnacle_power_throttled_since_boot`, `barnacle_power_cpu_temperature_celsius` | Raspberry Pi power (only where `vcgencmd` exists) |
| `barnacle_backup_ok`, `barnacle_backup_findings`, `barnacle_backup_oldest_success_timestamp` | backup jobs (only when a backup app is found) |
| `barnacle_ups_ok`, `barnacle_ups_on_battery`, `barnacle_ups_replace_battery`, `barnacle_ups_charge`, `barnacle_ups_runtime` (s), `barnacle_ups_load`, `barnacle_ups_input_voltage` | UPS (only when one is found) |
| `barnacle_disk_temperature_celsius{disk,model}`, `_power_on_hours`, `_reallocated_sectors`, `_pending_sectors`, `_offline_uncorrectable`, `_crc_errors`, `barnacle_disk_ok` | per disk |
| `barnacle_exposure_status`, `barnacle_router_upnp`, `barnacle_components_eol` | 1 = reachable from the internet (0 no sign, -1 not checked); router UPnP on; end-of-life QTS components |
| `barnacle_clock_offset_seconds`, `barnacle_net_reachable`, `barnacle_net_failing_runs` | clock and connectivity |
| `barnacle_posture_findings`, `barnacle_login_failures_24h`, `barnacle_errors_24h` | security |
| `barnacle_update_available`, `barnacle_last_health_timestamp` | updates, liveness |

Alert rules:

```yaml
groups:
  - name: barnacle
    rules:
      - alert: NasInternetExposed
        expr: barnacle_exposure_status == 1
        labels: { severity: critical }
        annotations: { summary: "NAS {{ $labels.host }} is reachable from the internet" }
      - alert: NasDiskFailing
        expr: barnacle_disks_failing > 0 or barnacle_raid_degraded > 0
        labels: { severity: critical }
        annotations: { summary: "Disk failing or RAID degraded on {{ $labels.host }}" }
      - alert: NasRansomwareCanary
        expr: barnacle_canary_tripped == 1
        labels: { severity: critical }
        annotations: { summary: "Ransomware canary tripped on {{ $labels.host }}" }
      - alert: NasClamdDown
        expr: barnacle_clamd_up == 0
        for: 30m
        labels: { severity: warning }
      - alert: NasSignaturesStale
        expr: barnacle_db_age_seconds > 3 * 86400
        labels: { severity: warning }
      - alert: NasInfectedFiles
        expr: barnacle_scan_infected > 0
        labels: { severity: critical }
      - alert: NasIntegrityChanged
        expr: barnacle_integrity_file_changes + barnacle_integrity_state_changes > 0
        labels: { severity: warning }
      - alert: NasMonitorSilent
        expr: time() - barnacle_last_health_timestamp > 3600
        labels: { severity: warning }
      - alert: NasWeeklyScanMissed
        expr: time() - barnacle_scan_last_timestamp{tier="weekly"} > 8 * 86400
        labels: { severity: warning }
```

Grafana: a stat panel per `canary_tripped`, `clamd_up`, `db_age_seconds / 3600`, and a time
series of `scan_files` / `scan_duration_seconds` by `tier` cover most needs.

---

## Remote syslog

```sh
SYSLOG_HOST="syslog.example.com"
SYSLOG_PORT="514"
SYSLOG_FACILITY="16"      # local0
```

Sent over UDP (RFC 3164) with tag `barnacle:`. QTS's own *Syslog Client* (Control Panel →
System Logs → Syslog Client Management) can additionally forward the whole QTS event log.

Test receiving end (from any Linux box with util-linux `logger`):

```sh
logger -n syslog.example.com -P 514 -d -t clamav-qnap "[Barnacle:test] hello"
```

---

## VirusTotal

With `VT_API_KEY` set (free key from virustotal.com, 4 lookups/minute), each detection is
looked up **by SHA-256 hash only**; files are never uploaded. The result is appended to the
alert, for example `VirusTotal: 54/72 engines flag sha256 ...`.

```sh
curl -s -H "x-apikey: $VT_API_KEY" \
     https://www.virustotal.com/api/v3/files/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f \
     | grep -o '"malicious": [0-9]*' | head -1
```

(That hash is the EICAR test file.)

---

## Status page and JSON

| URL (system port, default 8080 / HTTPS 4443) | Auth | Content |
|---|---|---|
| `/cgi-bin/qpkg/Barnacle/index.cgi` | QTS admin session | Status page with actions; also opened by App Center's *Open* |
| `/cgi-bin/qpkg/Barnacle/status.cgi` | `METRICS_TOKEN` or QTS admin session | JSON status |
| `/cgi-bin/qpkg/Barnacle/metrics.cgi` | `METRICS_TOKEN` or QTS admin session | Prometheus metrics |

`METRICS_TOKEN` is generated at first start. Pass it as `?token=...` (the QTS web server does not
hand the `Authorization` header to apps), and use HTTPS so it is not sent in clear text.
`METRICS_TOKEN="open"` makes both pages public again.

```sh
curl -sk "https://mynas.example.com:4443/cgi-bin/qpkg/Barnacle/status.cgi?token=$METRICS_TOKEN"
```

Status page actions (scan, update, integrity check/accept, check-up, canary re-arm/resume,
quarantine restore/delete, test notification) require a QTS administrator session and are
themselves logged as `[Barnacle:service]` events.

---

## Event reference

| Category | Default level | Raised by | Meaning |
|---|---|---|---|
| `canary` | critical | canary.sh | Canary changed/deleted, ransom notes or encrypted-file names appeared, or SMB delete/rename burst |
| `virus` | error | scan, clamd | Infected file |
| `process` | error | guard.sh | Program running from /tmp, /dev/shm or a deleted file; miner-like name |
| `service-error` | error | barnacle.sh | clamd failed to start |
| `integrity` | warning | guard.sh | Watched file or state changed since baseline |
| `health` | warning | health.sh | Service down/restarted, stale signatures, low disk, missed scans, clock off, no internet |
| `posture` | warning | posture.sh | Security check-up findings |
| `login-failures` | warning | health.sh | Failed logins over `LOGIN_FAIL_THRESHOLD` in 15 min |
| `update-failed` | warning | freshclam, sigs.sh | Signature download failed |
| `update-available` | warning | health.sh | Newer Barnacle (or ClamAV) release |
| `advisory-kev` | error | advisories.sh | Actively exploited QNAP vulnerability (CISA KEV) |
| `advisory-critical` | error | advisories.sh | Critical QNAP CVE that mentions QTS or an installed app |
| `advisory` | warning | advisories.sh | QNAP CVE, QNAP advisory, component CVE (HIGH) or CERT/CC note that concerns this NAS |
| `yara` | warning | yarascan.sh | A file matches a YARA rule (full rule set) |
| `disk-failing` | error | diskhealth.sh | SMART health failed, pending/offline sectors grew, self-test failed |
| `disk-warning` | warning | diskhealth.sh | Reallocated sectors, uncorrectable or CRC errors grew; too hot; disk gone |
| `raid` | error | diskhealth.sh | RAID array degraded or member failed |
| `raid-rebuild`, `disk-test`, `disk-ok` | info | diskhealth.sh | Rebuild started/finished, self-test started/passed |
| `fan` | error | sysmon.sh | A system fan stopped or is failing |
| `sys-temp` | warning | sysmon.sh | System or CPU temperature over its limit |
| `fan-ok`, `sys-temp-ok` | info | sysmon.sh | Fan running again, temperature back to normal |
| `power` | error | power.sh | Raspberry Pi under-voltage happening now |
| `power-warning` | warning | power.sh | Under-voltage or heat throttling since boot; soft temperature limit active |
| `power-ok` | info | power.sh | Power and temperature back to normal |
| `backup` | error | backup.sh | Backup app stopped, scheduled job overdue or never succeeded |
| `backup-warning` | warning | backup.sh | A backup run in the last 30 days failed or had errors |
| `backup-ok` | info | backup.sh | All backups up to date again |
| `ups-power` | error | ups.sh | On battery, battery low, UPS stopped answering |
| `ups-battery` | warning | ups.sh | Replace battery, overload, runtime below UPS_RUNTIME_MIN |
| `ups-ok` | info | ups.sh | Power back, UPS answers again |
| `exposure` | error | exposure.sh | The NAS looks reachable from the internet (inbound connections, logins, router UPnP forwards, lookup) |
| `exposure-ok` | info | exposure.sh | No sign of internet exposure any more |
| `scan-error` | warning | scan | Scan could not finish |
| `scan`, `sigs`, `integrity-ok`, `posture-ok`, `quarantine`, `service`, `test` | info | various | Routine events |

Change a level: `ALERT_<CATEGORY>=error|warning|info|off` in `barnacle.conf`, with
dashes as underscores (for example `ALERT_LOGIN_FAILURES=error`). Matching in QTS
Notification Center or any channel can use the tag text, e.g. `[Barnacle:canary]`.
