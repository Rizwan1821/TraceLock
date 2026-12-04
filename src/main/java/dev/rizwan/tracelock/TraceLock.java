package dev.rizwan.tracelock;

import dev.rizwan.tracelock.audit.HashChainJournal;
import dev.rizwan.tracelock.audit.JournalFile;
import dev.rizwan.tracelock.detect.DetectionRule;
import dev.rizwan.tracelock.detect.FailureThenSuccessRule;
import dev.rizwan.tracelock.detect.PasswordSprayRule;
import dev.rizwan.tracelock.io.CsvEventReader;
import dev.rizwan.tracelock.model.Finding;
import dev.rizwan.tracelock.model.SecurityEvent;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/** Defensive local authentication-event triage. Does not access remote systems. */
public final class TraceLock {
    private TraceLock() { }
    public static void main(String[] args) {
        if (args.length == 0 || (args.length == 1 && args[0].equals("--help"))) {
            System.out.println("TraceLock — explainable authentication-event triage");
            System.out.println("Usage: <events.csv> [--journal NEW_FILE]");
            System.out.println("       verify-journal FILE [--expect-head SHA256]");
            return;
        }
        try {
            if (args[0].equals("verify-journal")) {
                if (args.length != 2 && !(args.length == 4 && args[2].equals("--expect-head"))) {
                    throw new IllegalArgumentException("Use verify-journal FILE [--expect-head SHA256]");
                }
                var result = JournalFile.verify(Path.of(args[1]), args.length == 4 ? args[3] : null);
                System.out.println("Verified entries=" + result.entries() + " head=" + result.head());
            } else if (args.length == 1) {
                run(Path.of(args[0]));
            } else if (args.length == 3 && args[1].equals("--journal")) {
                run(Path.of(args[0]), Path.of(args[2]));
            } else {
                throw new IllegalArgumentException("Use --help for command syntax");
            }
        }
        catch (Exception ex) {
            System.err.println("TraceLock error: " + terminalText(ex.getMessage()));
            System.exit(2);
        }
    }
    static String terminalText(String text) {
        if (text == null) return "Unknown error";
        StringBuilder visible = new StringBuilder();
        text.codePoints().forEach(codePoint -> {
            if (Character.isISOControl(codePoint) || Character.getType(codePoint) == Character.FORMAT
                    || Character.getType(codePoint) == Character.LINE_SEPARATOR
                    || Character.getType(codePoint) == Character.PARAGRAPH_SEPARATOR) {
                visible.append(String.format("<U+%04X>", codePoint));
            } else {
                visible.appendCodePoint(codePoint);
            }
        });
        return visible.toString();
    }

    public static void run(Path csvPath) throws Exception {
        run(csvPath, null);
    }

    public static void run(Path csvPath, Path destination) throws Exception {
        List<SecurityEvent> events = new ArrayList<>();
        String sourceHash = CsvEventReader.read(csvPath, events::add);
        List<DetectionRule> rules = List.of(
                new PasswordSprayRule(4, Duration.ofMinutes(10)),
                new FailureThenSuccessRule(3, Duration.ofMinutes(15)));
        List<Finding> findings = new ArrayList<>();
        for (DetectionRule rule : rules) findings.addAll(rule.evaluate(events));
        findings.sort(Comparator.comparing(Finding::severity).reversed().thenComparing(Finding::firstSeen));

        HashChainJournal journal = new HashChainJournal();
        journal.append("ANALYSIS_START|events=" + events.size() + "|source_sha256=" + sourceHash);
        for (Finding f : findings) journal.append("FINDING|" + f.ruleId() + "|" + f.severity()
                + "|" + f.username() + "|" + f.sourceIp() + "|evidence=" + String.join(";", f.evidenceEventIds()));
        journal.append("ANALYSIS_END|findings=" + findings.size());

        if (destination != null) {
            var saved = JournalFile.write(destination, journal);
            System.out.println("Saved journal head=" + saved.head() + " entries=" + saved.entries());
        }
        System.out.println("=== TraceLock Investigation Report ===");
        System.out.println("Events loaded : " + events.size());
        System.out.println("Findings      : " + findings.size() + "\n");
        if (findings.isEmpty()) {
            System.out.println("No configured patterns detected. This is not proof the dataset is benign.\n");
        } else {
            for (int i = 0; i < findings.size(); i++) {
                Finding f = findings.get(i);
                System.out.printf("%d. [%s] %s%n", i+1, f.severity(), f.title());
                System.out.printf("   Rule      : %s%n", f.ruleId());
                System.out.printf("   Account   : %s%n", terminalText(f.username()));
                System.out.printf("   Source IP : %s%n", terminalText(f.sourceIp()));
                System.out.printf("   Window    : %s — %s%n", f.firstSeen(), f.lastSeen());
                System.out.printf("   Why       : %s%n", terminalText(f.explanation()));
                System.out.printf("   Evidence  : %s%n%n", terminalText(String.join(", ", f.evidenceEventIds())));
            }
        }
        System.out.println("Audit journal: " + journal.entries().size() + " entries; hash-chain valid = " + journal.verify());
        System.out.println("Note: findings are heuristics and require analyst validation.");
    }
}
