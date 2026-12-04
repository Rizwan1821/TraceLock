# Following a TraceLock investigation

Use the README's ten-event synthetic file. Before running it, identify the event IDs you would include in a multi-account failure window. Compare your selection with the terminal report.

| Read in order | What to trace |
| --- | --- |
| `io/CsvEventReader.java` under `src/main/java/dev/rizwan/tracelock` | The visitor receives each parsed row. The digest covers original bytes, including quoting and line endings. Change a line ending and compare source digests. |
| `model/SecurityEvent.java` | The constructor checks required fields and converts events into a fixed model shared by both rules. |
| `detect/PasswordSprayRule.java` | Two indexes bound the current time window. A count per account allows the oldest observation to leave while retaining other occurrences of the same account. |
| `detect/FailureThenSuccessRule.java` | An ordered deque retains recent failures per account. A success checks the deque against the configured threshold. |
| `TraceLock.java` and `audit/JournalFile.java` | The CLI records the source digest, finding summaries and completion. The verifier reads one bounded payload at a time, checks sequence, link and digest, then compares the optional external head. |

**Cost and storage.** Sorting out-of-order events costs O(n log n) time. Advancing the failure deque is linear after sorting. The distinct-account rule also maintains a sorted map with O(log u) updates for u active usernames. The parser visitor and verifier can consume a file incrementally. The CLI retains typed events for sorting, so its memory grows with input. The journal format limits one payload to 1 MiB and the file to 64 MiB. There is no database, web API or account service. Filesystem access controls protect the inputs and outputs.

**Debugging exercise.** Use a disposable directory. Export a journal, save the head in a different location and run both verification modes. Compare a truncated fixture with an intact journal from a different investigation. Internal verification rejects the truncated file. The separate trusted head distinguishes the intact substitute.

**Interview questions.** Why hash the input during parsing? It binds the recorded digest to the exact bytes consumed. Why can an unkeyed chain be rewritten? Anyone with the file can recompute digests, so an independently protected head establishes what was previously recorded. Why preserve the whole earliest qualifying window? It keeps earlier evidence-selection behavior and lets an analyst review every matching event.

**Independent extension.** Implement a file adapter for a single documented Windows or Linux export. Normalize to `SecurityEvent`, preserve source provenance and run the existing rules without changing them. Include benign, malformed and duplicate observations in the adapter tests.
