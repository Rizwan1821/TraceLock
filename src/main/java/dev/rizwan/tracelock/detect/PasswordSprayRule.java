package dev.rizwan.tracelock.detect;

import dev.rizwan.tracelock.model.Finding;
import dev.rizwan.tracelock.model.SecurityEvent;
import dev.rizwan.tracelock.model.SecurityEvent.EventType;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/** Flags one source IP failing against multiple distinct accounts inside a time window. */
public final class PasswordSprayRule implements DetectionRule {
    private final int minimumDistinctUsers;
    private final Duration window;

    public PasswordSprayRule(int minimumDistinctUsers, Duration window) {
        if (minimumDistinctUsers < 2) throw new IllegalArgumentException("minimumDistinctUsers must be >= 2");
        if (window == null || window.isZero() || window.isNegative()) throw new IllegalArgumentException("window must be positive");
        this.minimumDistinctUsers = minimumDistinctUsers;
        this.window = window;
    }
    @Override public String id() { return "TL-AUTH-001"; }

    @Override public List<Finding> evaluate(List<SecurityEvent> events) {
        List<SecurityEvent> failures = events.stream()
                .filter(e -> e.type() == EventType.LOGIN && !e.success())
                .sorted(Comparator.comparing(SecurityEvent::timestamp)).toList();
        Map<String, List<SecurityEvent>> byIp = failures.stream()
                .collect(Collectors.groupingBy(SecurityEvent::sourceIp, TreeMap::new, Collectors.toList()));
        List<Finding> findings = new ArrayList<>();
        for (var entry : byIp.entrySet()) {
            List<SecurityEvent> ipEvents = entry.getValue();
            Map<String, Integer> users = new TreeMap<>();
            int end = 0;
            for (int start = 0; start < ipEvents.size(); start++) {
                SecurityEvent first = ipEvents.get(start);
                Instant from = first.timestamp();
                while (end < ipEvents.size() && Duration.between(from, ipEvents.get(end).timestamp()).compareTo(window) <= 0) {
                    users.merge(ipEvents.get(end++).username(), 1, Integer::sum);
                }
                if (users.size() >= minimumDistinctUsers) {
                    List<SecurityEvent> slice = ipEvents.subList(start, end);
                    findings.add(new Finding(id(), Finding.Severity.HIGH, "Possible password-spray pattern",
                            "One source IP recorded failed logins against " + users.size()
                                    + " distinct accounts within " + window.toMinutes()
                                    + " minutes (" + String.join(", ", users.keySet())
                                    + "). Validate against expected NAT/VPN traffic.",
                            "multiple", entry.getKey(), from, slice.get(slice.size()-1).timestamp(),
                            slice.stream().map(SecurityEvent::eventId).distinct().toList()));
                    break;
                }
                users.compute(first.username(), (name, count) -> count == 1 ? null : count - 1);
            }
        }
        return List.copyOf(findings);
    }
}
