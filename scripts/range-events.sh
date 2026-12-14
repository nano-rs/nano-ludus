#!/usr/bin/env bash
# Show what the range's SIEM has stored in OCSF: event counts by source and
# class, and by host.
#
#   scripts/range-events.sh [siem-ip] [hours]     (defaults: 10.1.10.10, 6)
#
# Runs over SSH as the template's debian user and uses sudo on the SIEM box,
# so it asks for those passwords itself.
#
# Supports both nano v2.6+ (nano/spool via the local /api/search API using the
# per-range admin file at /root/.nano-lab-admin) and legacy ClickHouse ranges
# (falling back to clickhouse-client inside nano-clickhouse if running). No
# password is passed on a command line or printed.
set -euo pipefail

host=${1:-10.1.10.10}
hours=${2:-6}
if ! [[ "$hours" =~ ^[1-9][0-9]*$ ]] || (( hours > 8760 )); then
    echo "hours must be a positive integer between 1 and 8760" >&2
    exit 2
fi

# Runs as root on the SIEM box. $1 is the hour window.
remote=$(cat <<'REMOTE'
set -euo pipefail
HOURS="$1"

if [[ -n "$(docker ps -q --filter 'name=^/nano-clickhouse$' --filter 'status=running' 2>/dev/null)" ]]; then
    docker exec -i -e HOURS="$HOURS" nano-clickhouse sh -s <<'CONTAINER'
set -eu
export CLICKHOUSE_USER=nanosiem CLICKHOUSE_PASSWORD="$CLICKHOUSE_NANOSIEM_PASSWORD"
q() { clickhouse-client --format PrettyCompactMonoBlock -q "$1"; }

echo "== nanosiem.ocsf_logs, last $HOURS h, by source and class"
q "SELECT source_type, class_name, count() AS events, max(timestamp) AS latest
   FROM nanosiem.ocsf_logs
   WHERE timestamp > now() - INTERVAL $HOURS HOUR
   GROUP BY source_type, class_name
   ORDER BY events DESC
   LIMIT 30"

col=$(clickhouse-client -q "SELECT name FROM system.columns
   WHERE database = 'nanosiem' AND table = 'ocsf_logs'
     AND name IN ('device.hostname', 'src_host_unified', 'src_endpoint.hostname')
   ORDER BY indexOf(['device.hostname', 'src_host_unified', 'src_endpoint.hostname'], name)
   LIMIT 1")
if [ -n "$col" ]; then
    echo "== by host ($col)"
    q "SELECT \`$col\` AS host, source_type, count() AS events, max(timestamp) AS latest
       FROM nanosiem.ocsf_logs
       WHERE timestamp > now() - INTERVAL $HOURS HOUR
       GROUP BY host, source_type
       ORDER BY host, events DESC"
else
    echo "== no host column found; host-like columns in ocsf_logs:"
    clickhouse-client -q "SELECT name FROM system.columns
       WHERE database = 'nanosiem' AND table = 'ocsf_logs' AND name ILIKE '%host%'
       FORMAT TSV"
fi
CONTAINER
    exit 0
fi

# nano v2.6+ nano/spool path: query the local nano search API using the
# per-range credentials kept mode 0600 in /root/.nano-lab-admin.
python3 -I - "$HOURS" <<'PY'
import datetime as dt
import json
import pathlib
import sys
import urllib.error
import urllib.parse
import urllib.request

hours = int(sys.argv[1])
if hours < 1 or hours > 8760:
    sys.exit("error: hours must be between 1 and 8760")

admin_file = pathlib.Path("/root/.nano-lab-admin")
pw_file = pathlib.Path("/root/.nano-lab-admin-password")
if not admin_file.is_file():
    sys.exit("error: neither nano-clickhouse container nor /root/.nano-lab-admin found on SIEM host")

creds = {}
for line in admin_file.read_text(encoding="utf-8").splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        creds[k.strip()] = v.strip()

email = creds.get("email") or "admin@lab.local"
password = creds.get("password") or ""
if not password and pw_file.is_file():
    password = pw_file.read_text(encoding="utf-8").strip()
if not password:
    sys.exit("error: admin password missing from /root/.nano-lab-admin and /root/.nano-lab-admin-password")

raw_url = (creds.get("url") or "http://127.0.0.1:8080").strip()
parsed = urllib.parse.urlsplit(raw_url)
scheme = parsed.scheme.lower()
if scheme not in ("http", "https") or not parsed.hostname:
    sys.exit(f"error: invalid url in /root/.nano-lab-admin: {raw_url!r}")
try:
    port = parsed.port
except ValueError as exc:
    sys.exit(f"error: invalid port in /root/.nano-lab-admin url {raw_url!r}: {exc}")

path_prefix = parsed.path.rstrip("/")
if scheme == "http":
    # Prefer loopback for plain HTTP so local queries do not hairpin.
    host_port = f"127.0.0.1:{port}" if port else "127.0.0.1"
    base = f"http://{host_port}{path_prefix}"
else:
    # Keep original hostname for HTTPS so TLS certificate verification succeeds.
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    host_port = f"{host}:{port}" if port else host
    base = f"https://{host_port}{path_prefix}"

# Bypass HTTP_PROXY/HTTPS_PROXY so local admin credentials never leave the SIEM host.
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def post_json(path, payload, token=None):
    headers = {"Content-Type": "application/json", "x-nano-cache-bypass": "1"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        base + path,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with opener.open(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:300]
        sys.exit(f"error: {path} returned HTTP {exc.code}: {body}")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        sys.exit(f"error: failed to reach local nano API at {base}{path}: {exc}")
    except json.JSONDecodeError as exc:
        sys.exit(f"error: invalid JSON response from {path}: {exc}")
    if not isinstance(data, dict):
        sys.exit(f"error: unexpected response shape from {path}")
    return data

login = post_json("/api/auth/login", {"email": email, "password": password})
token = ((login.get("tokens") or {}).get("access_token")) or ""
if not token:
    sys.exit("error: login to local nano API succeeded without an access_token")

end = dt.datetime.now(dt.timezone.utc)
start = end - dt.timedelta(hours=hours)
time_range = {
    "start": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
    "end": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
}

def fmt_cell(col, val):
    if val is None:
        return ""
    if col == "latest" and isinstance(val, (int, float)) and val >= 1_000_000_000_000:
        return dt.datetime.fromtimestamp(val / 1000.0, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(val)

def print_table(title, query, columns):
    print(f"== {title}")
    res = post_json(
        "/api/search",
        {
            "query": query,
            "limit": 100,
            "skip_histogram": True,
            "skip_field_stats": True,
            "use_cache": False,
            "time_range": time_range,
        },
        token=token,
    )
    rows = res.get("results") or []
    if not rows:
        print("  (0 rows)")
        return
    formatted = [[fmt_cell(c, r.get(c)) for c in columns] for r in rows]
    widths = [max(len(c), *(len(row[idx]) for row in formatted)) for idx, c in enumerate(columns)]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    print(fmt.format(*columns))
    print("  ".join("-" * w for w in widths))
    for row in formatted:
        print(fmt.format(*row))

print_table(
    f"nano/spool OCSF events, last {hours} h, by source and class",
    "| stats count() as events, max(time) as latest by metadata.log_source, class_name | sort - events | head 30",
    ["metadata.log_source", "class_name", "events", "latest"],
)
print()
print_table(
    f"by host (device.hostname), last {hours} h",
    "| stats count() as events, max(time) as latest by device.hostname, metadata.log_source | sort device.hostname, - events | head 50",
    ["device.hostname", "metadata.log_source", "events", "latest"],
)
PY
REMOTE
)

ssh -t -- "debian@$host" "sudo bash -c $(printf '%q' "$remote") range-events $(printf '%q' "$hours")"
