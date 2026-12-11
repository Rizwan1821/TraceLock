"""Check the independent reader against a journal written by the packaged Java CLI."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from verify_journal import verify


JAR = Path(__file__).resolve().parents[1] / "target" / "tracelock-1.1.0.jar"


class JournalCompatibility(unittest.TestCase):
    def test_anchored_java_export_and_rejections(self):
        fixture = Path(__file__).resolve().parents[1] / "data" / "sample-events.csv"
        with tempfile.TemporaryDirectory() as tmp:
            journal = Path(tmp) / "case.tlj"
            raw = subprocess.check_output(["java", "-jar", str(JAR), str(fixture), "--journal",
                                          str(journal), "--json"], text=True)
            head = json.loads(raw)["journalHead"]
            summary = verify(journal, head, fixture)
            self.assertEqual(summary, dict(entries=4, head=head, source_verified=True))
            self.assertFalse(verify(journal, head)["source_verified"])
            with self.assertRaises(ValueError):
                verify(journal, "0" * 64)
            edited = Path(tmp) / "edited.csv"
            edited.write_bytes(fixture.read_bytes() + b"\n")
            with self.assertRaises(ValueError):
                verify(journal, head, edited)
            original = journal.read_bytes()
            for invalid in [original[:-1], original + b"!", bytes([original[0] ^ 1]) + original[1:],
                            original[:48] + bytes([original[48] ^ 1]) + original[49:]]:
                journal.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    verify(journal, head)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        JAR = Path(sys.argv.pop(1)).resolve()
    unittest.main()
