package dev.rizwan.tracelock.io;

import dev.rizwan.tracelock.model.SecurityEvent;
import dev.rizwan.tracelock.model.SecurityEvent.EventType;
import java.io.*;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import java.util.function.Consumer;

/** One local UTF-8 record per line. Retains only the current row when used with a visitor. */
public final class CsvEventReader {
    static final String HEADER = "timestamp,event_id,username,source_ip,type,success,detail";
    private CsvEventReader() {}

    public static List<SecurityEvent> read(Path path) throws IOException {
        List<SecurityEvent> events = new ArrayList<>();
        read(path, events::add);
        return List.copyOf(events);
    }

    public static String read(Path path, Consumer<SecurityEvent> visitor) throws IOException {
        return EventInput.read(path, EventInput.Format.CSV, visitor).sha256();
    }

    static SecurityEvent parse(String raw) {
        List<String> c = columns(raw);
        return new SecurityEvent(Instant.parse(c.get(0).strip()), c.get(1), c.get(2), c.get(3),
                EventType.valueOf(c.get(4).strip().toUpperCase(Locale.ROOT)),
                parseBoolean(c.get(5).strip()), c.get(6));
    }

    private static List<String> columns(String row) {
        List<String> values = new ArrayList<>(7);
        StringBuilder field = new StringBuilder();
        boolean quoted = false, closed = false;
        for (int i = 0; i < row.length(); i++) {
            char ch = row.charAt(i);
            if (quoted) {
                if (ch != '"') field.append(ch);
                else if (i + 1 < row.length() && row.charAt(i + 1) == '"') {
                    field.append('"');
                    i++;
                } else {
                    quoted = false;
                    closed = true;
                }
            } else if (ch == ',') {
                if (values.size() == 6) throw new IllegalArgumentException("Extra column");
                values.add(field.toString());
                field.setLength(0);
                closed = false;
            } else if (ch == '"' && field.isEmpty() && !closed) {
                quoted = true;
            } else if (closed || ch == '"') {
                throw new IllegalArgumentException("Invalid CSV quoting");
            } else {
                field.append(ch);
            }
        }
        if (quoted || values.size() != 6) throw new IllegalArgumentException("Expected seven complete columns");
        values.add(field.toString());
        return values;
    }

    private static boolean parseBoolean(String text) {
        if (text.equalsIgnoreCase("true")) return true;
        if (text.equalsIgnoreCase("false")) return false;
        throw new IllegalArgumentException("success must be true or false");
    }
}
