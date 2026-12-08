# Build a fake Hybrid Backup Sync 3 install for backup.sh tests.
#   python3 make-hbs.py <dir> < spec.json
# spec: [{"id", "name", "schedule": [{"type": "cron", "cron_start": "0 1 * * *"}], "enable",
#         "runs": [[start_epoch, stop_epoch, status, error_count], ...]}, ...]
import json, os, sqlite3, sys
d = sys.argv[1]
cc = os.path.join(d, "CloudConnector3"); os.makedirs(cc, exist_ok=True)
os.makedirs(os.path.join(d, "python", "bin"), exist_ok=True)
py = os.path.join(d, "python", "bin", "python")
if not os.path.exists(py): os.symlink(sys.executable, py)
spec = json.load(sys.stdin)
c = sqlite3.connect(os.path.join(cc, "config.db"))
c.execute("create table jobs (key text, value text)")
c.execute("create table credentials (key text, value text)")
c.execute("insert into credentials values ('x', '{\"token\": \"CREDENTIAL-MUST-NOT-LEAK\"}')")
h = sqlite3.connect(os.path.join(cc, "job_history.db"))
h.execute("create table job_history (job_id text, detail text)")
for j in spec:
    job = {"_id": j["id"], "name": j["name"], "schedule": j.get("schedule", []), "enable": j.get("enable", True),
           "job_type": "backup", "_type": "nas", "backup.source": ["share1"], "remote.root": "target/" + j["name"],
           "encrypt.password": "PASSWORD-MUST-NOT-LEAK"}  # pragma: allowlist-secret  (fake placeholder; the tests check it is never read)
    c.execute("insert into jobs values (?, ?)", (j["id"], json.dumps(job)))
    for st, sp, status, errs in j.get("runs", []):
        h.execute("insert into job_history values (?, ?)", (j["id"], json.dumps(
            {"start_time": st, "stop_time": sp, "status": status, "error_count": errs, "progress": 100})))
c.commit(); h.commit()
