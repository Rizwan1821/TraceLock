package dev.rizwan.tracelock.detect;

import dev.rizwan.tracelock.model.SecurityEvent;
import dev.rizwan.tracelock.model.SecurityEvent.EventType;
import org.junit.jupiter.api.Test;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class DetectionRuleTest {
    private SecurityEvent event(String id, int minute, String user, String ip, boolean success) {
        return new SecurityEvent(Instant.parse("2026-01-01T00:00:00Z").plusSeconds(minute*60L),
                id, user, ip, EventType.LOGIN, success, "test");
    }
    @Test void detectsFailuresAcrossDistinctAccounts() {
        var events = List.of(event("e1",0,"alice","203.0.113.9",false),
                event("e2",1,"bob","203.0.113.9",false), event("e3",2,"carol","203.0.113.9",false),
                event("e4",3,"david","203.0.113.9",false));
        var findings = new PasswordSprayRule(4, Duration.ofMinutes(10)).evaluate(events);
        assertEquals(1, findings.size());
        assertEquals("TL-AUTH-001", findings.get(0).ruleId());
        assertEquals(4, findings.get(0).evidenceEventIds().size());
    }
    @Test void ignoresFailuresOutsideConfiguredWindow() {
        var events = List.of(event("e1",0,"alice","203.0.113.9",false),
                event("e2",20,"bob","203.0.113.9",false), event("e3",40,"carol","203.0.113.9",false),
                event("e4",60,"david","203.0.113.9",false));
        assertTrue(new PasswordSprayRule(4, Duration.ofMinutes(10)).evaluate(events).isEmpty());
    }
    @Test void detectsRepeatedFailuresFollowedBySuccess() {
        var events = List.of(event("e1",0,"alice","203.0.113.9",false),
                event("e2",1,"alice","203.0.113.9",false), event("e3",2,"alice","203.0.113.9",false),
                event("e4",3,"alice","203.0.113.9",true));
        var findings = new FailureThenSuccessRule(3, Duration.ofMinutes(15)).evaluate(events);
        assertEquals(1, findings.size());
        assertEquals("TL-AUTH-002", findings.get(0).ruleId());
        assertTrue(findings.get(0).explanation().contains("3 failed login"));
    }

    @Test void earliestQualifyingWindowKeepsBoundaryAndAllEvidence() {
        var events = List.of(event("stale", 0, "a", "host", false), event("end", 21, "c", "host", false),
                event("first", 11, "b", "host", false), event("second", 11, "b", "host", false),
                event("third", 20, "a", "host", false));
        var result = new PasswordSprayRule(3, Duration.ofMinutes(10)).evaluate(events);
        assertEquals(1, result.size());
        assertEquals(List.of("first", "second", "third", "end"), result.get(0).evidenceEventIds());
    }

    @Test void sameTimestampIsNotEvidenceThatFailurePrecededSuccess() {
        var rule = new FailureThenSuccessRule(2, Duration.ofMinutes(15));
        var earlier = event("earlier", 0, "alice", "host", false);
        var tied = event("tied", 1, "alice", "host", false);
        var login = event("login", 1, "alice", "host", true);
        var later = event("later", 2, "alice", "host", true);

        for (var input : List.of(List.of(earlier, tied, login), List.of(login, earlier, tied))) {
            assertTrue(rule.evaluate(input).isEmpty());
        }
        var findings = rule.evaluate(List.of(later, tied, login, earlier));
        assertEquals(1, findings.size());
        assertEquals(List.of("earlier", "tied", "later"), findings.get(0).evidenceEventIds());
    }

    @Test void expiredFailuresAndDifferentAccountsDoNotCountTowardSuccess() {
        var events = List.of(event("expired", 0, "a", "host", false), event("other", 6, "b", "host", false),
                event("boundary", 5, "a", "host", false), event("recent", 19, "a", "host", false),
                event("success", 20, "a", "host", true));
        assertTrue(new FailureThenSuccessRule(3, Duration.ofMinutes(15)).evaluate(events).isEmpty());
        var result = new FailureThenSuccessRule(2, Duration.ofMinutes(15)).evaluate(events);
        assertEquals(List.of("boundary", "recent", "success"), result.get(0).evidenceEventIds());
    }
}
