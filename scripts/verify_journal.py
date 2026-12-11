"""Verify a TraceLock TLJ1 file against a separately recorded SHA-256 head."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct


def read_exact(stream, count):
    data = stream.read(count)
    if len(data) != count:
        raise ValueError("Truncated journal")
    return data


def verify(path, expected_head, source=None):
    if not re.fullmatch(r"[0-9a-f]{64}", expected_head):
        raise ValueError("Expected a lowercase SHA-256 head")
    previous = bytes(32)
    source_digest = None
    with path.open("rb") as stream:
        magic, count = struct.unpack(">4sI", read_exact(stream, 8))
        if magic != b"TLJ1" or not 1 <= count <= 100_000:
            raise ValueError("Invalid journal header")
        for sequence in range(1, count + 1):
            index, link, length = struct.unpack(">I32sI", read_exact(stream, 40))
            if index != sequence or link != previous:
                raise ValueError(f"Invalid sequence or link at entry {sequence}")
            if not 1 <= length <= 1 << 20 or stream.tell() + length + 32 > 64 << 20:
                raise ValueError(f"Invalid payload size at entry {sequence}")
            payload = read_exact(stream, length)
            text = payload.decode("utf-8")
            if sequence == 1 and source is not None:
                matches = re.findall(r"(?:^|\|)source_sha256=([0-9a-f]{64})(?=\||$)", text)
                if not text.startswith("ANALYSIS_START|") or len(matches) != 1:
                    raise ValueError("Missing or ambiguous source digest in opening record")
                source_digest = matches[0]
            prefix = f"{sequence}\n{previous.hex()}\n".encode("ascii")
            previous = hashlib.sha256(prefix + payload).digest()
            if read_exact(stream, 32) != previous:
                raise ValueError(f"Digest mismatch at entry {sequence}")
        if stream.read(1) or previous.hex() != expected_head:
            raise ValueError("Trailing bytes or trusted head mismatch")
    if source is not None:
        digest = hashlib.sha256()
        with source.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                digest.update(chunk)
        if digest.hexdigest() != source_digest:
            raise ValueError("Source file differs from the journal")
    return dict(entries=count, head=previous.hex(), source_verified=source is not None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path)
    parser.add_argument("--expect-head", required=True)
    parser.add_argument("--source", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.journal, args.expect_head, args.source)))
    except (OSError, ValueError) as error:
        # A private path can contain terminal controls. Avoid displaying it on I/O errors.
        parser.exit(2, ("Unable to read case file" if isinstance(error, OSError) else str(error)) + "\n")
