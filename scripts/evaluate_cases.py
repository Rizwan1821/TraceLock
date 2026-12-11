"""Evaluate a packaged TraceLock JAR against independently labelled synthetic cases."""
import argparse
import csv
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import tempfile


def evaluate(jar, cases, directory):
    counts = dict(TP=0, FP=0, TN=0, FN=0)
    rows = []
    for case in cases:
        source = directory / "case.csv"
        with source.open("w", encoding="utf-8", newline="") as out:
            writer = csv.writer(out)
            writer.writerow(["timestamp", "event_id", "username", "source_ip", "type", "success", "detail"])
            for index, (offset, account, host, success) in enumerate(case["events"]):
                stamp = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=offset)
                writer.writerow([stamp.isoformat(), f"event-{index}", account, f"192.0.2.{host}",
                                 "LOGIN", str(success).lower(), "synthetic"])
        result = subprocess.run(["java", "-jar", str(jar), str(source), "--json"],
                                capture_output=True, check=True, text=True)
        report = json.loads(result.stdout)
        rules = sorted(finding["ruleId"] for finding in report["findings"])
        if rules != sorted(case["expected_rules"]) or report["events"] != len(case["events"]):
            raise ValueError(f"Regression in {case['case']}: rules={rules}, events={report['events']}")
        if rules:
            classification = "TP" if case["incident"] else "FP"
        else:
            classification = "FN" if case["incident"] else "TN"
        counts[classification] += 1
        rows.append(dict(case=case["case"], rules=rules, classification=classification))
    return dict(cases=rows, counts=counts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jar", type=Path)
    args = parser.parse_args()
    fixtures = Path(__file__).resolve().parents[1] / "data" / "evaluation" / "auth-cases.json"
    with tempfile.TemporaryDirectory() as tmp:
        result = evaluate(args.jar.resolve(), json.loads(fixtures.read_text(encoding="utf-8")), Path(tmp))
    print(json.dumps(result, indent=2))
