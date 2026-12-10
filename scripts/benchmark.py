"""Measure the packaged Java CLI on synthetic CSV including a high-volume, single-account failure stream."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("jar", type=Path)
p.add_argument("--events", type=int, default=100000)
p.add_argument("--java", default="java")
args = p.parse_args()
if not 10 <= args.events <= 1000000:
    p.error("--events must be between 10 and 1000000")
sample = Path(__file__).resolve().parents[1] / "data" / "sample-events.csv"
java = [args.java, "-jar", str(args.jar.resolve())]
with tempfile.TemporaryDirectory() as tmp:
    path, journal = Path(tmp) / "synthetic.csv", Path(tmp) / "case.tlj"
    start = datetime(2026, 10, 1, tzinfo=timezone.utc)
    with path.open("w", encoding="utf-8", newline="\n") as out:
        out.write(sample.read_text().rstrip() + "\n")
        for i in range(args.events - 10):
            stamp = (start + timedelta(milliseconds=i)).isoformat()
            ok = i % 2 == 1
            account = "heartbeat" if ok else "expired-service-credential"
            out.write(f"{stamp},bench-{i},{account},192.0.2.123,LOGIN,{str(ok).lower()},synthetic\n")
    tick = time.perf_counter()
    report = subprocess.check_output([*java, str(path), "--journal", str(journal)], text=True)
    elapsed = time.perf_counter() - tick
    # The investigation JVM is the only child launched before this measurement.
    peak_rss_kib = None
    if sys.platform.startswith("linux"):
        import resource
        peak_rss_kib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    head = re.search(r"head=([0-9a-f]{64})", report)
    if not head or f"Events loaded : {args.events}\n" not in report or "Findings      : 2\n" not in report:
        raise RuntimeError("Synthetic investigation count mismatch")
    rule_ids = re.findall(r"^   Rule      : (.+)$", report, re.MULTILINE)
    if sorted(rule_ids) != ["TL-AUTH-001", "TL-AUTH-002"]:
        raise RuntimeError("Unexpected detection rules in synthetic investigation")
    subprocess.run([*java, "verify-journal", str(journal), "--expect-head", head[1]],
                   check=True, stdout=subprocess.DEVNULL)
    print(json.dumps(dict(events=args.events, input_bytes=path.stat().st_size, findings=2,
                          seconds=round(elapsed, 3), events_per_second=round(args.events / elapsed),
                          rule_ids=rule_ids, peak_rss_kib=peak_rss_kib, anchored_journal_verified=True)))
