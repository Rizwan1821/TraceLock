package dev.rizwan.tracelock.detect;

import dev.rizwan.tracelock.model.Finding;
import dev.rizwan.tracelock.model.SecurityEvent;
import dev.rizwan.tracelock.model.SecurityEvent.EventType;
import java.time.Duration;
import java.util.*;

public final class FailureThenSuccessRule implements DetectionRule {
    private final int minimumFailures;
    private final Duration window;

    public FailureThenSuccessRule(int minimumFailures, Duration window) {
        if (minimumFailures < 1) throw new IllegalArgumentException("minimumFailures must be >= 1");
        if (window == null || window.isNegative() || window.isZero()) throw new IllegalArgumentException("window must be positive");
        this.minimumFailures = minimumFailures; this.window = window;
    }
    @Override public String id() { return "TL-AUTH-002"; }

    @Override public List<Finding> evaluate(List<SecurityEvent> events) {
        Map<String, List<SecurityEvent>> byUser = new TreeMap<>();
        events.stream().filter(e -> e.type() == EventType.LOGIN)
                .forEach(e -> byUser.computeIfAbsent(e.username(), ignored -> new ArrayList<>()).add(e));
        List<Finding> findings = new ArrayList<>();
        byUser.forEach((user, timeline) -> {
            // A timestamp tie cannot establish that a failure preceded a login.
            timeline.sort(Comparator.comparing(SecurityEvent::timestamp)
                    .thenComparing(SecurityEvent::success, Comparator.reverseOrder())
                    .thenComparing(SecurityEvent::eventId));
            Deque<SecurityEvent> failures = new ArrayDeque<>();
            for (SecurityEvent success : timeline) {
                while (!failures.isEmpty() && Duration.between(failures.getFirst().timestamp(), success.timestamp()).compareTo(window) > 0) {
                    failures.removeFirst();
                }
                if (!success.success()) {
                    failures.addLast(success);
                    continue;
                }
                if (failures.size() >= minimumFailures) {
                    List<String> ids = new ArrayList<>(failures.stream().map(SecurityEvent::eventId).toList());
                    ids.add(success.eventId());
                    findings.add(new Finding(id(), Finding.Severity.MEDIUM,
                            "Repeated failures followed by a successful login",
                            user + " had " + failures.size() + " failed login(s) followed by a success within "
                                    + window.toMinutes() + " minutes. Validate the session and MFA context.",
                            user, success.sourceIp(), failures.getFirst().timestamp(), success.timestamp(), ids));
                    break;
                }
            }
        });
        return List.copyOf(findings);
    }
}
