# TraceLock

TraceLock reads a normalized authentication-event file and prints an investigation report. Start with the evidence IDs under each finding, then check the original logs and expected sign-in activity before escalating.

![Terminal output from executing TraceLock against the bundled synthetic CSV](docs/images/triage-run.png)

## Read the sample investigation

Use Java 17 or newer and Maven.

```sh
mvn package
java -jar target/tracelock-1.0.0.jar data/sample-events.csv
```

The fixture contains 10 events and produces two findings:

| Rule | Evidence to review |
| --- | --- |
| TL-AUTH-001 | Failed attempts from one source against four accounts within 10 minutes. Check whether a shared NAT or VPN explains the common source. |
| TL-AUTH-002 | Three failures before a successful sign-in on one account within 15 minutes. Check the session and MFA context. |

The reader hashes the source bytes during parsing and delivers typed events one row at a time. The CLI retains those events so it can sort out-of-order exports. Both rules advance a time window and emit the evidence IDs for the first qualifying pattern per group.

## Preserve and verify a case journal

```sh
java -jar target/tracelock-1.0.0.jar data/sample-events.csv --journal case.tlj
java -jar target/tracelock-1.0.0.jar verify-journal case.tlj
java -jar target/tracelock-1.0.0.jar verify-journal case.tlj --expect-head YOUR_RECORDED_SHA256
```

Save the printed head separately in trusted case records. The standalone verifier recomputes every link. Supplying a trusted head also detects substitution with another internally consistent file. The first entry includes the exact input file's SHA-256. The export uses a verified temporary file and requires a fresh destination on a filesystem supporting hard links. It records identifiers in plaintext. Use an operator-private folder with a retention policy. An unanchored file can be replaced and rehashed by anyone who can write it.

## Prepare an input

The UTF-8 file must use this header:

```csv
timestamp,event_id,username,source_ip,type,success,detail
```

Use ISO-8601 timestamps and `true` or `false` in `success`. The example file shows supported event names. The parser accepts seven columns, including quoted commas and doubled quotes within a single line. It rejects malformed quoting and lines longer than 65,536 UTF-16 code units. Embedded newlines are unsupported. Process authorized local exports only. Terminal output renders control and direction characters as visible code points, so evidence text cannot supply terminal escape sequences.

Run `mvn test` for parser, detection, journal and terminal output regressions. Findings are heuristic. No remote sign-in, blocking or external evidence retention is performed.

For a reproducible synthetic investigation, run `python3 scripts/benchmark.py target/tracelock-1.0.0.jar` after packaging. Read [the source walkthrough](LEARNING.md) for debugging and exercises.

MIT. See [LICENSE](LICENSE). Maintainer [Rizwan Abdul](https://github.com/Rizwan1821).
