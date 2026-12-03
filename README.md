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

The process reads the file into memory, parses typed events, runs the two correlation rules, sorts findings by severity and links journal entries with SHA-256. The journal exists only for the life of the command. A party able to rewrite every entry can also recalculate the chain.

## Prepare an input

The UTF-8 file must use this header:

```csv
timestamp,event_id,username,source_ip,type,success,detail
```

Use ISO-8601 timestamps and `true` or `false` in `success`. The example file shows supported event names. The parser expects seven comma-delimited fields and has no quote or embedded-comma support. Process authorized local exports only. Terminal output renders control and direction characters as visible code points, so evidence text cannot supply terminal escape sequences.

Run `mvn test` for parser, detection, journal and terminal output regressions. Findings are heuristic. No remote sign-in, blocking or external evidence retention is performed.

MIT. See [LICENSE](LICENSE). Maintainer [Rizwan Abdul](https://github.com/Rizwan1821).
