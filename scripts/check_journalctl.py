"""Round-trip a synthetic private journal through systemd and the packaged CLI on Linux."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def run(jar, journal_remote, directory):
    messages = ["Failed password for guest from 192.0.2.8 port 5000 ssh2"] * 3
    messages.append("Accepted publickey for guest from 192.0.2.8 port 5000 ssh2")
    messages.append("Disconnected from guest")
    entries = []
    for index, message in enumerate(messages):
        entries.append(f"__REALTIME_TIMESTAMP={1767225600000000 + index * 1000000}\n"
                       "_BOOT_ID=00000000000000000000000000000001\n"
                       f"SYSLOG_IDENTIFIER=sshd\nMESSAGE={message}\n\n")
    binary = directory / "fixture.journal"
    subprocess.run([journal_remote, "--seal=no", f"--output={binary}", "-"],
                   input="".join(entries), text=True, check=True)
    export = directory / "ssh.jsonl"
    with export.open("wb") as stream:
        subprocess.run(["journalctl", f"--file={binary}", "--no-pager", "-t", "sshd", "-o", "json"],
                       stdout=stream, check=True)
    result = subprocess.check_output(["java", "-jar", str(jar), str(export), "--format", "journald", "--json"])
    report = json.loads(result)
    assert report["events"] == 4 and report["source"]["skipped"] == 1
    assert report["source"]["sha256"] == hashlib.sha256(export.read_bytes()).hexdigest()
    assert [f["ruleId"] for f in report["findings"]] == ["TL-AUTH-002"]
    assert report["findings"][0]["evidenceEventIds"] == [f"line-{n}" for n in range(1, 5)]
    print("Verified 5 exported journal records, 4 accepted logins/failures, 1 skipped, 1 finding.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jar", type=Path)
    parser.add_argument("--journal-remote", default="/usr/lib/systemd/systemd-journal-remote")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        run(args.jar.resolve(), args.journal_remote, Path(tmp))
