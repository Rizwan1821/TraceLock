package dev.rizwan.tracelock;

import dev.rizwan.tracelock.model.SecurityEvent;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Bounds normalized data retained while the CLI collects an investigation. */
final class InvestigationInput {
    final List<SecurityEvent> events = new ArrayList<>();
    private final Set<String> ids = new HashSet<>();
    private final int maxEvents;
    private long remainingKeyChars;

    InvestigationInput(int maxEvents, long maxKeyChars) {
        if (maxEvents < 1 || maxKeyChars < 1) {
            throw new IllegalArgumentException("Investigation limits must be positive");
        }
        this.maxEvents = maxEvents;
        this.remainingKeyChars = maxKeyChars;
    }

    void add(SecurityEvent event) {
        if (events.size() >= maxEvents) throw new IllegalArgumentException("Investigation exceeds --max-events");
        long chars = (long) event.eventId().length() + event.username().length() + event.sourceIp().length();
        if (chars > remainingKeyChars) throw new IllegalArgumentException("Investigation exceeds --max-key-chars");
        if (!ids.add(event.eventId())) throw new IllegalArgumentException("Ambiguous duplicate event ID");
        remainingKeyChars -= chars;
        // The source hash binds raw detail. Neither rule needs that text in memory.
        events.add(event.detail().isEmpty() ? event : new SecurityEvent(event.timestamp(), event.eventId(),
                event.username(), event.sourceIp(), event.type(), event.success(), ""));
    }
}
