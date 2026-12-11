# TraceLock

TraceLock investigates authorized local authentication exports in Java. Start with a finding's evidence IDs, then check the original logs and expected sign-in activity before escalating.

![Terminal output from executing TraceLock against the bundled synthetic CSV](docs/images/triage-run.png)

## Read the sample investigation

Use Java 17 or newer and Maven.

```sh
mvn package
java -jar target/tracelock-1.1.0.jar data/sample-events.csv
```

The fixture contains 10 events and produces two findings:

| Rule | Evidence to review |
| --- | --- |
| TL-AUTH-001 | Failed attempts from one source against four accounts within 10 minutes. Check whether a shared NAT or VPN explains the common source. |
| TL-AUTH-002 | Three failures at strictly earlier timestamps on one account within 15 minutes of a successful sign-in. Check the session and MFA context. |

The reader hashes the source bytes during parsing and delivers typed events one row at a time. The CLI retains IDs, normalized account and source fields, event types, outcomes and timestamps for out-of-order analysis. It discards free-text detail after validating each row. The public reader API still returns detail. Both rules advance a time window and emit the evidence IDs for the first qualifying pattern per group.

A CLI investigation accepts up to 1,000,000 normalized events and 67,108,864 UTF-16 code units across event IDs, usernames and source addresses by default. Set `--max-events` and `--max-key-chars` to positive limits appropriate for your machine. Exceeding either limit stops the case before report or journal publication. Actual JVM memory also includes sorting, findings and output serialization. Raising the limits requires sufficient heap. Splitting an investigation can miss correlations across the split.

## Preserve and verify a case journal

```sh
java -jar target/tracelock-1.1.0.jar data/sample-events.csv --journal case.tlj
java -jar target/tracelock-1.1.0.jar verify-journal case.tlj
java -jar target/tracelock-1.1.0.jar verify-journal case.tlj --expect-head YOUR_RECORDED_SHA256
```

Save the printed head separately in trusted case records. The standalone verifier recomputes every link. Supplying a trusted head also detects substitution with another internally consistent file. The first entry includes the exact input file's SHA-256. The export uses a verified temporary file and requires a fresh destination on a filesystem supporting hard links. It records identifiers in plaintext. Use an operator-private folder with a retention policy. An unanchored file can be replaced and rehashed by anyone who can write it.

For a second implementation using only Python's standard library, pass the separately stored head and the original export:

```sh
python3 scripts/verify_journal.py case.tlj --expect-head YOUR_RECORDED_SHA256 --source data/sample-events.csv
```

This reader checks TLJ1 framing, sequence, UTF-8 payloads, every digest and the final head. With `--source` it streams the export and compares its exact bytes with the digest in the opening record. It does not need Java or the detection rules. Protect the trusted head separately from the case files.

## CSV and JSON Lines

CSV is the default. Use UTF-8 with this header.

```csv
timestamp,event_id,username,source_ip,type,success,detail
```

Use ISO-8601 timestamps and `true` or `false` in `success`. The example file shows supported event names. The parser accepts seven columns, including quoted commas and doubled quotes within a single line. It rejects malformed quoting and lines longer than 65,536 UTF-16 code units. Embedded newlines are unsupported. Process authorized local exports only. Terminal output renders control and direction characters as visible code points, so evidence text cannot supply terminal escape sequences.

Run `mvn test` for parser, detection, journal and terminal output regressions. Findings are heuristic. No remote sign-in, blocking or external evidence retention is performed.

With `--format jsonl`, write one JSON object per line with the CSV field names, a JSON boolean for `success` and an optional string `detail`. All formats require unique event IDs within the investigation. Malformed input stops the run before journal publication. Use a separate file for each host and log rotation.

## Host exports

For Linux OpenSSH, export a bounded time interval into a private directory. The adapter reads journal microsecond timestamps and recognizes failed and accepted password, public key and keyboard-interactive messages. Evidence IDs refer to physical line numbers.

```sh
umask 077
journalctl --since yesterday -t sshd -t sshd-session -t sshd-auth -o json > ssh.jsonl
java -jar target/tracelock-1.1.0.jar ssh.jsonl --format journald
```

To verify the Linux adapter without touching a host's system journal, run `python3 scripts/check_journalctl.py target/tracelock-1.1.0.jar` on a machine with `journalctl` and `systemd-journal-remote` installed. Pass `--journal-remote PATH` if the helper is installed elsewhere. On Debian 13 with systemd 257.13 this test wrote a temporary binary journal, exported it through the real `journalctl` command and verified the source hash, four normalized records, one skipped message and all four evidence IDs. The five OpenSSH messages were synthetic.

On Windows with permission to read the Security log, use the following PowerShell projection in a private directory. It takes named fields from each 4624 or 4625 event. Evidence IDs refer to Security record numbers. Domain-qualified usernames remain distinct. Entries missing a usable address or account are excluded.

```powershell
$filter = @{ LogName = 'Security'; Id = 4624,4625; StartTime = (Get-Date).AddDays(-1) }
Get-WinEvent -FilterHashtable $filter -Oldest -ErrorAction Stop | ForEach-Object {
    $event = $_
    $fields = @{}
    foreach ($item in ([xml]$event.ToXml()).Event.EventData.Data) {
        $fields[$item.GetAttribute('Name')] = $item.InnerText
    }
    @{
        Id = $event.Id
        RecordId = $event.RecordId
        TimeCreated = $event.TimeCreated.ToUniversalTime().ToString('o')
        TargetUserName = [string]$fields.TargetUserName
        TargetDomainName = [string]$fields.TargetDomainName
        IpAddress = [string]$fields.IpAddress
    } | ConvertTo-Json -Compress
} | Set-Content -Encoding utf8 security.jsonl
java -jar target/tracelock-1.1.0.jar security.jsonl --format windows
```

Check the skipped count against the source. The adapters support these export shapes. Windows projection coverage uses synthetic fixtures. Direct EVTX, arbitrary syslog lines and cross-host identity resolution are outside their scope. Event IDs identify records within the file bound to the journal by its SHA-256.

## Change thresholds and inspect the timeline

```sh
java -jar target/tracelock-1.1.0.jar data/sample-events.csv --spray-users 4 --spray-minutes 10 --failures 3 --success-minutes 15 --journal sample.tlj --json > sample.json
```

The example uses the defaults. Durations and failure counts must be positive integers. Spraying requires at least two accounts. JSON version 1 includes the active policy, source digest, skipped count, findings, chronological timeline of cited events and journal head. Raw detail is omitted. The journal binds the policy and findings to the source. Verify a separate JSON report by replaying the same file and settings and comparing its contents. Protect report files and recordings of the trusted head. Shell redirection can overwrite an existing report.

For a reproducible synthetic investigation, run `python3 scripts/benchmark.py target/tracelock-1.1.0.jar` after packaging. Set `--events` to 10000, 100000 or 1000000. The script verifies both expected rule IDs and the journal head. It reports investigation wall time and, on Linux, peak JVM resident memory in KiB. Fixture generation and independent verification are outside the timed interval. The reader streams rows, but detection currently retains the dataset in memory. Read [the source walkthrough](LEARNING.md) for debugging and exercises.

TraceLock is MIT licensed. The packaged JAR includes Google's Gson JSON library under Apache 2.0. [Project licence](LICENSE) · [Gson licence](src/main/resources/META-INF/LICENSE-gson.txt)
