"""Offline wire proof: rendered Vector sinks -> loopback HEC mock, no VM setup.

Uses only fake test credentials. Verifies both:
1. Default in-range nano/spool target (:18080, indexer_acknowledgements_enabled = false)
   renders cleanly and delivers all three sources without calling /services/collector/ack.
2. Hosted / ClickHouse target (indexer_acknowledgements_enabled = true) delivers all
   three sources and polls /services/collector/ack receipts.
"""
import gzip
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


ROOT = Path(__file__).resolve().parents[1]
IMAGE = os.environ.get(
    "VECTOR_IMAGE",
    "timberio/vector:0.62.0-alpine@sha256:149c77c09aabf16a3aa543abf9cea2e2152c1d9a7d4a45669fe7ad05f4ed8b27",
)
SAMPLES = {
    "windows_event": {"event_id": 4624, "event_data": {"TargetUserName": "lab-user"}},
    "windows_sysmon": {"event_id": 1, "event_data": {"Image": "C:\\Windows\\System32\\cmd.exe"}},
    "conduit_proxy": {"method": "GET", "url": "https://example.test/", "status": 200},
}
TOKENS = {st: f"TESTTOKEN-{st}-wire-0123456789abcdef" for st in SAMPLES}


def render_aggregator(temp: str, extra_vars: dict) -> str:
    out = Path(temp)
    variables = {"render_parts": ["aggregator"], "out_dir": temp, **extra_vars}
    vars_file = out / "vars.json"
    vars_file.write_text(json.dumps(variables))
    rendered = subprocess.run(
        [
            "ansible-playbook",
            "-i",
            str(ROOT / "tests/inventory.ini"),
            str(ROOT / "tests/render.yml"),
            "-e",
            "@" + str(vars_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=90,
    )
    assert rendered.returncode == 0, "wire scenario rendering failed (output withheld)"
    return (out / "aggregator.toml").read_text()


def run_wire_case(*, expect_ack: bool) -> None:
    lock = threading.Lock()
    events: list[str] = []
    acks: list[int] = []
    errors: list[str] = []
    ack_seq = 0
    delivered_ev = threading.Event()

    class HEC(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, body, status=200):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self.send({"text": "HEC is healthy", "code": 17})

        def do_POST(self):
            nonlocal ack_seq
            raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if self.headers.get("Content-Encoding") == "gzip":
                raw = gzip.decompress(raw)
            if self.path == "/services/collector/ack":
                if not expect_ack:
                    with lock:
                        errors.append("unexpected_ack_poll")
                    return self.send({"text": "Not Found"}, status=404)
                ids = json.loads(raw)["acks"]
                with lock:
                    acks.extend(ids)
                    if set(events) == set(SAMPLES):
                        delivered_ev.set()
                return self.send({"acks": {str(i): True for i in ids}})
            try:
                assert self.path == "/services/collector/event"
                auth = self.headers.get("Authorization", "")
                route = next(st for st, value in TOKENS.items() if auth == "Splunk " + value)
                decoder = json.JSONDecoder()
                data = raw.decode().strip()
                batch_routes: list[str] = []
                while data:
                    event, end = decoder.raw_decode(data)
                    assert event["sourcetype"] == route
                    assert isinstance(event["event"], str), "HEC payload must be the original message"
                    assert json.loads(event["event"]) == SAMPLES[route], "parser input was nested or changed"
                    batch_routes.append(route)
                    data = data[end:].lstrip()
                resp = {"text": "Success", "code": 0}
                with lock:
                    events.extend(batch_routes)
                    if expect_ack:
                        ack_seq += 1
                        resp["ackId"] = ack_seq
                    elif set(events) == set(SAMPLES):
                        delivered_ev.set()
                self.send(resp)
            except Exception as exc:
                with lock:
                    errors.append(type(exc).__name__)
                self.send({"text": "Invalid payload", "code": 6})

    with ThreadingHTTPServer(("0.0.0.0", 0), HEC) as server, tempfile.TemporaryDirectory(prefix="ludus-wire-") as temp:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            out = Path(temp)
            extra = {
                "nano_ingest_url": f"http://host.docker.internal:{server.server_port}",
                "nano_ingest_source_tokens": TOKENS,
            }
            if not expect_ack:
                extra["nano_ingest_indexer_acknowledgements"] = False
            config = render_aggregator(temp, extra)
            want_line = f"acknowledgements.indexer_acknowledgements_enabled = {'true' if expect_ack else 'false'}"
            assert want_line in config, f"expected {want_line!r} in rendered config"

            config = re.sub(
                r"\[sources.agents\]\n.*?(?=\n\[|\n#)",
                '[sources.agents]\ntype = "stdin"\ndecoding.codec = "json"\n',
                config,
                flags=re.S,
            )
            config = config.replace('data_dir = "/var/lib/vector"', 'data_dir = "/tmp/vector-wire"')
            config = config.replace('type = "disk"\nmax_size = 1073741824', 'type = "memory"\nmax_events = 100')
            config = config.replace(
                'compression = "gzip"',
                'compression = "gzip"\nbatch.timeout_secs = 0.1\nacknowledgements.query_interval = 1',
            )
            (out / "wire.toml").write_text(config)
            payload = "".join(
                json.dumps({"source_type": st, "message": json.dumps(sample)}) + "\n"
                for st, sample in SAMPLES.items()
            )
            name = out.name
            run = subprocess.Popen(
                [
                    "docker",
                    "run",
                    "--rm",
                    "-i",
                    "--name",
                    name,
                    "--add-host",
                    "host.docker.internal:host-gateway",
                    "-v",
                    f"{temp}:/cfg:ro",
                    "-v",
                    f"{temp}/secrets:/etc/vector/secrets:ro",
                    IMAGE,
                    "--config",
                    "/cfg/wire.toml",
                    "--require-healthy",
                    "true",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            try:
                run.stdin.write(payload.encode())
                run.stdin.close()
                run.stdin = None
                delivered = delivered_ev.wait(20)
            finally:
                subprocess.run(
                    ["docker", "stop", "--timeout", "2", name],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                )
                output, _ = run.communicate(timeout=10)
            if not delivered:
                diagnostic = output.decode(errors="replace")
                for value in TOKENS.values():
                    diagnostic = diagnostic.replace(value, "<redacted-test-token>")
                print("\n".join(diagnostic.splitlines()[-80:]), file=sys.stderr)
                raise AssertionError(f"Vector did not deliver all source messages (expect_ack={expect_ack})")
            with lock:
                assert not errors, f"HEC wire errors (expect_ack={expect_ack}): {errors}"
                assert sorted(set(events)) == sorted(SAMPLES), "not every source reached HEC with its own token"
                if expect_ack:
                    assert acks, "rendered ACK sender did not poll HEC receipts"
                else:
                    assert not acks, "nano/spool sender unexpectedly polled /services/collector/ack"
        finally:
            server.shutdown()


# 0a. Verify default in-range nano/spool target derives :18080 and disables indexer ACKs.
with tempfile.TemporaryDirectory(prefix="ludus-spool-defaults-") as temp:
    spool_cfg = render_aggregator(
        temp,
        {"nanosiem_siem_ip": "10.5.10.10", "nano_ingest_source_tokens": TOKENS},
    )
    assert 'endpoint = "http://10.5.10.10:18080"' in spool_cfg, "default in-range endpoint must be :18080"
    assert (
        "acknowledgements.indexer_acknowledgements_enabled = false" in spool_cfg
    ), "default in-range nano/spool (:18080) must disable Splunk indexer acknowledgements"

# 0b. Verify legacy ClickHouse override (:8088) enables indexer ACKs (including when ACK var is null).
with tempfile.TemporaryDirectory(prefix="ludus-ch-defaults-") as temp:
    ch_cfg = render_aggregator(
        temp,
        {
            "nanosiem_siem_ip": "10.5.10.10",
            "nano_ingest_port": 8088,
            "nano_api_port": 80,
            "nano_ingest_indexer_acknowledgements": None,
            "nano_ingest_source_tokens": TOKENS,
        },
    )
    assert 'endpoint = "http://10.5.10.10:8088"' in ch_cfg, "legacy ClickHouse endpoint must be :8088"
    assert (
        "acknowledgements.indexer_acknowledgements_enabled = true" in ch_cfg
    ), "legacy ClickHouse (:8088) must keep Splunk indexer acknowledgements enabled"

# 1. nano/spool wire proof (no /services/collector/ack)
run_wire_case(expect_ack=False)
# 2. Hosted / ClickHouse wire proof (with /services/collector/ack)
run_wire_case(expect_ack=True)
print("wire: nano/spool (:18080, no-ack) and hosted/legacy (ack) HEC proofs passed")
