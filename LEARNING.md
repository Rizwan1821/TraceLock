# Following a TraceLock investigation

Use the README's ten-event synthetic file. Before running it, identify the event IDs you would include in a multi-account failure window. Compare your selection with the terminal report.

| Read in order | What to trace |
| --- | --- |
| `io/EventInput.java` under `src/main/java/dev/rizwan/tracelock` | The shared reader hashes original bytes. Follow a row into `CsvEventReader` or `JsonEvents`. Change a line ending and compare source digests. |
| `model/SecurityEvent.java` | The constructor checks required fields and converts events into a fixed model shared by both rules. |
| `detect/PasswordSprayRule.java` | Two indexes bound the current time window. A count per account allows the oldest observation to leave while retaining other occurrences of the same account. |
| `detect/FailureThenSuccessRule.java` | An ordered deque retains recent failures per account. A success checks the deque against the configured threshold. |
| `TraceLock.java` and `audit/JournalFile.java` | The CLI records the source digest, finding summaries and completion. The verifier reads one bounded payload at a time, checks sequence, link and digest, then compares the optional external head. |

**Cost and storage.** Sorting out-of-order events costs O(n log n) time. Advancing the failure deque is linear after sorting. The distinct-account rule also maintains a sorted map with O(log u) updates for u active usernames. The parser visitor and verifier can consume a file incrementally. The CLI retains typed events for sorting, so its memory grows with input. The journal format limits one payload to 1 MiB and the file to 64 MiB. There is no database, web API or account service. Filesystem access controls protect the inputs and outputs.

**Debugging exercise.** Use a disposable directory. Export a journal, save the head in a different location and run both verification modes. Compare a truncated fixture with an intact journal from a different investigation. Internal verification rejects the truncated file. The separate trusted head distinguishes the intact substitute.

**Interview questions.** Why hash the input during parsing? It binds the recorded digest to the exact bytes consumed. Why can an unkeyed chain be rewritten? Anyone with the file can recompute digests, so an independently protected head establishes what was previously recorded. Why preserve the whole earliest qualifying window? It keeps earlier evidence-selection behavior and lets an analyst review every matching event.

**Replay exercise.** Run the sample with `--json`, then add `--spray-users 5`. Follow `Policy.rules()` and `Report.create()`. The source digest stays constant. The journal head changes because the policy is recorded. The timeline sorts only events referenced by surviving findings. Look in `ExportTest` for Windows domain and SSH timestamp boundary cases.

**Independent extension.** Add counts by exclusion reason for host logs. Preserve privacy by aggregating unknown message types without storing their text. Explain how you would distinguish an empty log from a format the adapter failed to recognize.

## Synthetic CSV benchmark

Measured 10 December 2026 at source revision `e781e2ac5954dc38e655d4c83dda7fac543d2269` on Debian 13 x86-64, AMD EPYC 9V74, OpenJDK 21.0.13.1 with default JVM settings. Maven 3.9.11 compiled for Java 17. Each row is one fresh JVM run, including startup, analysis and journal publication. Fixture generation and the separate verification JVM are outside the measurement.

| Events | CSV bytes | Elapsed seconds | Peak JVM RSS (KiB) |
| ---: | ---: | ---: | ---: |
| 10,000 | 958,690 | 0.373 | 79,556 |
| 100,000 | 9,688,050 | 0.896 | 205,084 |
| 1,000,000 | 97,881,740 | 3.870 | 1,026,192 |

All three runs returned both expected rule IDs and verified the saved journal against the head printed by the investigation. At one million rows the process used about 1 GiB. A dataset with many distinct accounts, longer identifiers or larger findings can behave differently.

```sh
mvn clean verify
for events in 10000 100000 1000000; do
    python3 scripts/benchmark.py target/tracelock-1.1.0.jar --events "$events"
done
```

### Retained-input limits

On 11 December 2026, the same three CSV sizes were run against the input limits and their parent revision `9107631`. Both used Debian 13 x86-64, AMD EPYC 7763, Maven 3.9.11, and OpenJDK 21.0.13.1 with default heap settings. Use the commands above to repeat each run. The original rows above used a different host.

| Events | Parent seconds | With limits, seconds | Parent peak RSS, KiB | With limits, KiB |
| ---: | ---: | ---: | ---: | ---: |
| 10,000 | 0.729 | 0.654 | 103,384 | 104,088 |
| 100,000 | 1.555 | 1.716 | 213,708 | 202,428 |
| 1,000,000 | 5.633 | 5.952 | 1,057,532 | 907,516 |

Each measurement used one fresh investigation JVM. Both rule IDs matched and the separate verifier accepted each journal head. Times and memory vary by machine and JVM. At one million events the process still used about 886 MiB. The limits reject an oversized case as a whole. They do not enable streaming correlation over arbitrarily large datasets.

### Measure false alerts on labelled cases

Run `python3 scripts/evaluate_cases.py target/tracelock-1.1.0.jar`. The 12 synthetic investigations in `data/evaluation/auth-cases.json` include an incident label based on the written scenario and a separate list of rule matches expected from the log. Each event lists seconds since 2026-01-01 00:00 UTC, account, last octet of a documentation address and success. Context and labels stay outside the CLI input.

Treating any finding as a positive case gave 3 true positives, 2 false positives, 6 true negatives and 1 false negative. Precision was 3/5 and recall was 3/4. A legitimate helpdesk recovery and an office password reset both triggered rules. One confirmed unauthorized sign-in had no preceding failure pattern. These hand-authored examples exercise known boundaries; they cannot estimate production accuracy.
