package dev.rizwan.tracelock;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import dev.rizwan.tracelock.audit.JournalFile;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

class ExportTest {
    @TempDir Path dir;

    String output(String format, String rows, String... options) throws Exception {
        Path input = Files.writeString(dir.resolve("input"), rows);
        var args = new ArrayList<>(List.of(input.toString(), "--json", "--format", format));
        args.addAll(List.of(options));
        var bytes = new ByteArrayOutputStream();
        var original = System.out;
        try (var stream = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
            System.setOut(stream);
            TraceLock.investigate(args.toArray(String[]::new));
        } finally {
            System.setOut(original);
        }
        return bytes.toString(StandardCharsets.UTF_8);
    }

    static JsonObject json(String value) {
        return JsonParser.parseString(value).getAsJsonObject();
    }

    @Test void orderedSshTimelineUsesPhysicalLinesAndOmitsRawMessage() throws Exception {
        String rows = """
            {"SYSLOG_IDENTIFIER":"sshd-session","__REALTIME_TIMESTAMP":"1767225660000001","MESSAGE":"Accepted publickey for guest from 2001:db8::2 port 900 ssh2: PRIVATE-CONTEXT"}
            {"SYSLOG_IDENTIFIER":"sshd","MESSAGE":"disconnected"}
            {"SYSLOG_IDENTIFIER":"sshd","__REALTIME_TIMESTAMP":"1767225600000001","MESSAGE":"Failed password for invalid user guest from 2001:db8::2 port 900 ssh2"}
            {"SYSLOG_IDENTIFIER":"other"}
            """;
        var file = dir.resolve("case.tlj");
        String raw = output("journald", rows, "--failures", "1", "--success-minutes", "1", "--journal", file.toString());
        var result = json(raw);
        assertFalse(raw.contains("PRIVATE-CONTEXT"));
        assertEquals(2, result.getAsJsonObject("source").get("skipped").getAsInt());
        var first = result.getAsJsonArray("timeline").get(0).getAsJsonObject();
        assertEquals("line-3", first.get("eventId").getAsString());
        assertEquals("2026-01-01T00:00:00.000001Z", first.get("timestamp").getAsString());
        assertEquals(3, JournalFile.verify(file, result.get("journalHead").getAsString()).entries());
        assertTrue(json(output("journald", rows)).getAsJsonArray("findings").isEmpty());
    }

    @Test void windowsDomainsSeparateAccountsAndUnknownAddressesAreExcluded() throws Exception {
        String rows = """
            {"Id":4625,"RecordId":11,"TimeCreated":"2026-01-01T00:00:00Z","IpAddress":"192.0.2.1","TargetUserName":"guest","TargetDomainName":"LAB"}
            {"Id":4625,"RecordId":12,"TimeCreated":"2026-01-01T00:00:01Z","IpAddress":"192.0.2.1","TargetUserName":"guest","TargetDomainName":"OTHER"}
            {"Id":4624,"RecordId":13,"TimeCreated":"2026-01-01T00:00:02Z","IpAddress":"192.0.2.1","TargetUserName":"guest","TargetDomainName":"LAB"}
            {"Id":4625,"IpAddress":"-","TargetUserName":"guest"}
            {"Id":4634}
            """;
        var result = json(output("windows", rows, "--spray-users", "2", "--spray-minutes", "1", "--failures", "1"));
        assertEquals(2, result.getAsJsonArray("findings").size());
        assertEquals(2, result.getAsJsonObject("source").get("skipped").getAsInt());
        assertEquals(3, result.getAsJsonArray("timeline").size());
        assertEquals("LAB\\guest", result.getAsJsonArray("timeline").get(0).getAsJsonObject().get("username").getAsString());
        assertThrows(IllegalArgumentException.class, () -> output("windows", rows.replace(":11,", ":0,")));
    }

    private static final String EVENT = """
            {"event_id":"one","username":"a\\u202eb","timestamp":"2026-01-01T00:00:00Z","type":"LOGIN","success":false,"source_ip":"192.0.2.1","detail":"PRIVATE","extra":[4]}
            """;

    @Test void policyBindsTheJournalEvenWithoutFindingsAndUnicodeSurvivesJson() throws Exception {
        var defaults = json(output("jsonl", EVENT));
        var changed = json(output("jsonl", EVENT, "--failures", "4"));
        assertNotEquals(defaults.get("journalHead"), changed.get("journalHead"));
        String rows = EVENT + EVENT.replace("one", "two").replace("false", "true")
                .replace("00:00:00Z", "00:00:01Z");
        String raw = output("jsonl", rows, "--failures", "1");
        assertFalse(raw.contains("PRIVATE"));
        assertFalse(raw.contains("\u202e"));
        assertEquals("a\u202eb", json(raw).getAsJsonArray("timeline").get(0).getAsJsonObject().get("username").getAsString());
    }

    @Test void malformedAndAmbiguousExportsNeverPublishPartialEvidence() throws Exception {
        var journal = dir.resolve("case");
        for (String bad : List.of("{", "{}", "[]", EVENT.strip() + "{}",
                EVENT.replace("false", "\"false\""), EVENT.replace("\"one\"", "17"),
                EVENT.replace("\"one\"", "\"\\ud800\""), EVENT.replace("false", "true,\"success\":false"),
                EVENT.replace("[4]", "[".repeat(32) + "1" + "]".repeat(32)))) {
            var ex = assertThrows(IllegalArgumentException.class, () -> output("jsonl", EVENT + bad, "--journal", journal.toString()));
            assertTrue(ex.getMessage().contains("line 2"));
            assertFalse(Files.exists(journal));
        }
        assertThrows(IllegalArgumentException.class, () -> output("jsonl", EVENT + EVENT, "--journal", journal.toString()));
        assertFalse(Files.exists(journal));
    }

    @Test void rawDetailIsAvailableToReadersButDiscardedBeforeCorrelation() throws Exception {
        var source = Path.of("data/sample-events.csv");
        var event = dev.rizwan.tracelock.io.CsvEventReader.read(source).get(0);
        assertFalse(event.detail().isEmpty());
        var input = new InvestigationInput(1, 1024);
        input.add(event);
        var retained = input.events.get(0);
        assertEquals("", retained.detail());
        assertEquals(event.eventId(), retained.eventId());
        assertEquals(event.timestamp(), retained.timestamp());
        assertEquals(event.username(), retained.username());
        assertEquals(event.sourceIp(), retained.sourceIp());
        assertEquals(event.success(), retained.success());
        assertEquals(event.type(), retained.type());
    }

    @Test void budgetsRejectTheWholeCaseAndLeaveSuccessfulEvidenceUnchanged() throws Exception {
        String first = "2026-06-15T09:00:00Z,a,user,host,LOGIN,false,detail";
        String second = "2026-06-15T09:01:00Z,b,user,host,LOGIN,true,detail";
        String csv = "timestamp,event_id,username,source_ip,type,success,detail\n" + first + "\n" + second;
        String expected = output("csv", csv, "--failures", "1");
        assertEquals(expected, output("csv", csv, "--failures", "1", "--max-events", "2",
                "--max-key-chars", "18"));
        for (String[] limit : List.of(new String[]{"--max-events", "1"},
                new String[]{"--max-key-chars", "17"}, new String[]{"--max-events", "0"},
                new String[]{"--max-key-chars", "-1"})) {
            Path journal = dir.resolve("case.tlj");
            assertThrows(IllegalArgumentException.class, () ->
                    output("csv", csv, limit[0], limit[1], "--journal", journal.toString()));
            assertFalse(Files.exists(journal));
        }
    }

    @Test void rejectsInvalidRuleOptions() {
        for (String flags : List.of("--json", "--failures", "--spray-users 1", "--spray-minutes 0",
                "--failures -1", "--success-minutes 0", "--unknown 1", "--journal --json")) {
            assertThrows(IllegalArgumentException.class, () -> output("jsonl", EVENT, flags.split(" ")));
        }
    }
}
