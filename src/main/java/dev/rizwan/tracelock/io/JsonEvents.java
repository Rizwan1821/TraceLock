package dev.rizwan.tracelock.io;

import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import dev.rizwan.tracelock.model.SecurityEvent;
import dev.rizwan.tracelock.model.SecurityEvent.EventType;
import java.io.IOException;
import java.io.StringReader;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Local, single-host exports. A null event counts as an unsupported record. */
final class JsonEvents {
    private static final Set<String> SSH = Set.of("sshd", "sshd-session", "sshd-auth");
    private static final Pattern LOGIN = Pattern.compile(
            "^(Failed|Accepted) (?:password|publickey|keyboard-interactive(?:/pam)?) for "
            + "(?:invalid user )?(\\S+) from ([0-9a-fA-F:.]+) port [0-9]{1,5}(?: ssh2.*)?$");

    private JsonEvents() {}

    static SecurityEvent parse(String row, EventInput.Format format, long line) throws IOException {
        var fields = new HashMap<String, Object>();
        try (var in = new JsonReader(new StringReader(row))) {
            in.setStrictness(Strictness.STRICT);
            in.setNestingLimit(16);
            in.beginObject();
            while (in.hasNext()) {
                String key = in.nextName();
                if (fields.containsKey(key)) throw new IllegalArgumentException("Repeated key");
                Object value = switch (in.peek()) {
                    case STRING -> in.nextString();
                    case BOOLEAN -> in.nextBoolean();
                    case NUMBER -> {
                        if (format == EventInput.Format.WINDOWS && (key.equals("Id") || key.equals("RecordId"))) {
                            yield in.nextString();
                        }
                        in.skipValue();
                        yield null;
                    }
                    default -> {
                        in.skipValue();
                        yield null;
                    }
                };
                fields.put(key, value);
            }
            in.endObject();
            if (in.peek() != JsonToken.END_DOCUMENT) throw new IllegalArgumentException("Trailing JSON");
        }
        return switch (format) {
            case JOURNALD -> ssh(fields, line);
            case WINDOWS -> windows(fields);
            case JSONL -> new SecurityEvent(Instant.parse(string(fields, "timestamp")),
                    string(fields, "event_id"), string(fields, "username"), string(fields, "source_ip"),
                    EventType.valueOf(string(fields, "type")), (Boolean) fields.get("success"),
                    fields.containsKey("detail") ? string(fields, "detail") : "");
            default -> throw new IllegalArgumentException("Expected JSON input");
        };
    }

    private static String string(Map<String, Object> fields, String key) {
        if (!(fields.get(key) instanceof String text)
                || text.codePoints().anyMatch(cp -> cp >= 0xD800 && cp <= 0xDFFF)) {
            throw new IllegalArgumentException("Expected valid string for " + key);
        }
        return text;
    }

    private static SecurityEvent ssh(Map<String, Object> fields, long line) {
        if (!SSH.contains(string(fields, "SYSLOG_IDENTIFIER"))) return null;
        var match = LOGIN.matcher(string(fields, "MESSAGE"));
        if (!match.matches()) return null;
        long micros = Long.parseLong(string(fields, "__REALTIME_TIMESTAMP"));
        if (micros <= 0) throw new IllegalArgumentException("Invalid journal timestamp");
        Instant stamp = Instant.ofEpochSecond(micros / 1_000_000, (micros % 1_000_000) * 1000);
        return new SecurityEvent(stamp, "line-" + line, match.group(2), match.group(3),
                EventType.LOGIN, match.group(1).equals("Accepted"), "");
    }

    private static SecurityEvent windows(Map<String, Object> fields) {
        int id = Integer.parseInt(string(fields, "Id"));
        if (id != 4624 && id != 4625) return null;
        String ip = string(fields, "IpAddress").strip();
        String user = string(fields, "TargetUserName").strip();
        if (ip.isEmpty() || ip.equals("-") || user.isEmpty() || user.equals("-")) return null;
        String domain = string(fields, "TargetDomainName").strip();
        if (!domain.isEmpty() && !domain.equals("-")) user = domain + "\\" + user;
        long record = Long.parseLong(string(fields, "RecordId"));
        if (record <= 0) throw new IllegalArgumentException("Invalid record ID");
        return new SecurityEvent(Instant.parse(string(fields, "TimeCreated")), "security-" + record,
                user, ip, EventType.LOGIN, id == 4624, "");
    }
}
