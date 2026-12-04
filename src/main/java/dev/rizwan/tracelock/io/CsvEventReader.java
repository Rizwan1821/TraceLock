package dev.rizwan.tracelock.io;

import dev.rizwan.tracelock.model.SecurityEvent;
import dev.rizwan.tracelock.model.SecurityEvent.EventType;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.*;
import java.util.function.Consumer;

/** One local UTF-8 record per line. Retains only the current row when used with a visitor. */
public final class CsvEventReader {
    private static final String HEADER = "timestamp,event_id,username,source_ip,type,success,detail";
    private static final int MAX_LINE = 65536;
    private CsvEventReader() {}

    public static List<SecurityEvent> read(Path path) throws IOException {
        List<SecurityEvent> events = new ArrayList<>();
        read(path, events::add);
        return List.copyOf(events);
    }

    public static String read(Path path, Consumer<SecurityEvent> visitor) throws IOException {
        MessageDigest digest;
        try { digest = MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException ex) { throw new IllegalStateException(ex); }
        try (var source = new DigestInputStream(Files.newInputStream(path), digest);
             var reader = new BufferedReader(new InputStreamReader(source, StandardCharsets.UTF_8.newDecoder()))) {
            String header = line(reader, 1);
            if (header == null) throw new IllegalArgumentException("CSV is empty");
            if (header.startsWith("\ufeff")) header = header.substring(1);
            if (!header.strip().equals(HEADER)) throw new IllegalArgumentException("Unexpected CSV header");
            for (int number = 2; ; number++) {
                String raw = line(reader, number);
                if (raw == null) break;
                if (raw.isBlank() || raw.stripLeading().startsWith("#")) continue;
                SecurityEvent event;
                try {
                    List<String> c = columns(raw);
                    event = new SecurityEvent(Instant.parse(c.get(0).strip()), c.get(1), c.get(2), c.get(3),
                            EventType.valueOf(c.get(4).strip().toUpperCase(Locale.ROOT)),
                            parseBoolean(c.get(5).strip()), c.get(6));
                } catch (RuntimeException ex) {
                    throw new IllegalArgumentException("Invalid event at line " + number, ex);
                }
                visitor.accept(event);
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private static String line(BufferedReader reader, int number) throws IOException {
        StringBuilder result = new StringBuilder();
        int ch;
        while ((ch = reader.read()) != -1) {
            if (ch == '\n') break;
            if (ch == '\r') {
                reader.mark(1);
                if (reader.read() != '\n') reader.reset();
                break;
            }
            if (result.length() >= MAX_LINE) throw new IOException("CSV line " + number + " exceeds 65536 characters");
            result.append((char) ch);
        }
        return ch == -1 && result.isEmpty() ? null : result.toString();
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
