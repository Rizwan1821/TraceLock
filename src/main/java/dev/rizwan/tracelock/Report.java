package dev.rizwan.tracelock;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonPrimitive;
import com.google.gson.JsonSerializer;
import dev.rizwan.tracelock.io.EventInput;
import dev.rizwan.tracelock.model.Finding;
import dev.rizwan.tracelock.model.SecurityEvent;
import java.time.Instant;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;

/** Only referenced evidence appears in the timeline. Free-text log details stay in the input. */
record Report(int version, EventInput.Format format, EventInput.Source source, TraceLock.Policy policy,
              int events, List<Finding> findings, List<Observation> timeline, String journalHead) {
    record Observation(Instant timestamp, String eventId, String username, String sourceIp, boolean success) {}

    private static final Gson JSON = new GsonBuilder().registerTypeAdapter(Instant.class,
            (JsonSerializer<Instant>) (time, type, context) -> new JsonPrimitive(time.toString())).create();

    static Report create(EventInput.Format format, EventInput.Source source, TraceLock.Policy policy,
                         List<SecurityEvent> events, List<Finding> findings, String head) {
        var evidence = new HashSet<String>();
        for (Finding finding : findings) evidence.addAll(finding.evidenceEventIds());
        var timeline = events.stream().filter(e -> evidence.contains(e.eventId()))
                .sorted(Comparator.comparing(SecurityEvent::timestamp))
                .map(e -> new Observation(e.timestamp(), e.eventId(), e.username(), e.sourceIp(), e.success()))
                .toList();
        return new Report(1, format, source, policy, events.size(), findings, timeline, head);
    }

    static String encode(Object value) {
        // Preserve Unicode identifiers exactly while keeping terminal output free of direction controls.
        String json = JSON.toJson(value);
        var safe = new StringBuilder(json.length());
        for (int i = 0; i < json.length(); i++) {
            char ch = json.charAt(i);
            if (ch < 127) safe.append(ch);
            else safe.append("\\u").append(java.util.HexFormat.of().toHexDigits(ch));
        }
        return safe.toString();
    }
}
