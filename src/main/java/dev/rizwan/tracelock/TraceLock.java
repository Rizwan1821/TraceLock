package dev.rizwan.tracelock;

import dev.rizwan.tracelock.audit.HashChainJournal;
import dev.rizwan.tracelock.audit.JournalFile;
import dev.rizwan.tracelock.detect.DetectionRule;
import dev.rizwan.tracelock.detect.FailureThenSuccessRule;
import dev.rizwan.tracelock.detect.PasswordSprayRule;
import dev.rizwan.tracelock.io.EventInput;
import dev.rizwan.tracelock.model.Finding;
import dev.rizwan.tracelock.model.SecurityEvent;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;

/** Defensive local authentication-event triage. Does not access remote systems. */
public final class TraceLock {
    private TraceLock() { }
    public static void main(String[] args) {
        if (args.length == 0 || (args.length == 1 && args[0].equals("--help"))) {
            System.out.println("TraceLock — explainable authentication-event triage");
            System.out.println("Usage: FILE [--format csv|jsonl|journald|windows] [--journal NEW_FILE] [--json]");
            System.out.println("       [--spray-users 4] [--spray-minutes 10] [--failures 3] [--success-minutes 15]");
            System.out.println("       [--max-events N] [--max-key-chars N]");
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
            } else {
                investigate(args);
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
        if (destination == null) investigate(csvPath.toString());
        else investigate(csvPath.toString(), "--journal", destination.toString());
    }

    record Policy(int sprayUsers, int sprayMinutes, int failures, int successMinutes) {
        List<DetectionRule> rules() {
            return List.of(new PasswordSprayRule(sprayUsers, Duration.ofMinutes(sprayMinutes)),
                    new FailureThenSuccessRule(failures, Duration.ofMinutes(successMinutes)));
        }
    }

    static void investigate(String... args) throws Exception {
        var format = EventInput.Format.CSV;
        Path destination = null;
        boolean json = false;
        int sprayUsers = 4, sprayMinutes = 10, failures = 3, successMinutes = 15;
        int maxEvents = 1_000_000;
        long maxKeyChars = 64L * 1024 * 1024;
        var supplied = new HashSet<String>();
        for (int i = 1; i < args.length; i++) {
            String option = args[i];
            if (!supplied.add(option)) throw new IllegalArgumentException("Repeated option " + option);
            if (option.equals("--json")) {
                json = true;
                continue;
            }
            if (++i == args.length || args[i].startsWith("--")) {
                throw new IllegalArgumentException("Missing value for " + option);
            }
            switch (option) {
                case "--format" -> format = EventInput.Format.valueOf(args[i].toUpperCase(Locale.ROOT));
                case "--journal" -> destination = Path.of(args[i]);
                case "--spray-users" -> sprayUsers = Integer.parseInt(args[i]);
                case "--spray-minutes" -> sprayMinutes = Integer.parseInt(args[i]);
                case "--failures" -> failures = Integer.parseInt(args[i]);
                case "--success-minutes" -> successMinutes = Integer.parseInt(args[i]);
                case "--max-events" -> maxEvents = Integer.parseInt(args[i]);
                case "--max-key-chars" -> maxKeyChars = Long.parseLong(args[i]);
                default -> throw new IllegalArgumentException("Unknown option " + option);
            }
        }
        var policy = new Policy(sprayUsers, sprayMinutes, failures, successMinutes);
        List<DetectionRule> rules = policy.rules();
        var input = new InvestigationInput(maxEvents, maxKeyChars);
        var source = EventInput.read(Path.of(args[0]), format, input::add);
        List<SecurityEvent> events = input.events;
        List<Finding> findings = new ArrayList<>();
        for (DetectionRule rule : rules) findings.addAll(rule.evaluate(events));
        findings.sort(Comparator.comparing(Finding::severity).reversed().thenComparing(Finding::firstSeen));

        HashChainJournal journal = new HashChainJournal();
        journal.append("ANALYSIS_START|events=" + events.size() + "|source_sha256=" + source.sha256()
                + "|format=" + format + "|skipped=" + source.skipped() + "|policy=" + Report.encode(policy));
        for (Finding f : findings) journal.append("FINDING|" + Report.encode(f));
        String head = journal.append("ANALYSIS_END|findings=" + findings.size()).hash();

        if (destination != null) {
            var saved = JournalFile.write(destination, journal);
            if (!json) System.out.println("Saved journal head=" + saved.head() + " entries=" + saved.entries());
        }
        if (json) {
            System.out.println(Report.encode(Report.create(format, source, policy, events, findings, head)));
            return;
        }
        System.out.println("=== TraceLock Investigation Report ===");
        System.out.println("Events loaded : " + events.size());
        System.out.println("Skipped       : " + source.skipped());
        System.out.println("Policy        : " + policy);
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
