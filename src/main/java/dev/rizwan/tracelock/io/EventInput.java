package dev.rizwan.tracelock.io;

import dev.rizwan.tracelock.model.SecurityEvent;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.function.Consumer;

/** Hash the original bytes once and decode bounded records into the selected schema. */
public final class EventInput {
    public enum Format { CSV, JSONL, JOURNALD, WINDOWS }
    public record Source(String sha256, long skipped) {}
    private static final int MAX_LINE = 65536;
    private EventInput() {}

    public static Source read(Path path, Format format, Consumer<SecurityEvent> visitor) throws IOException {
        MessageDigest digest;
        try { digest = MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException ex) { throw new IllegalStateException(ex); }
        long skipped = 0;
        try (var source = new DigestInputStream(Files.newInputStream(path), digest);
             var reader = new BufferedReader(new InputStreamReader(source, StandardCharsets.UTF_8.newDecoder()))) {
            for (long number = 1; ; number++) {
                String raw = line(reader, number);
                if (raw == null) {
                    if (number == 1) throw new IllegalArgumentException("Input is empty");
                    break;
                }
                if (number == 1 && raw.startsWith("\ufeff")) raw = raw.substring(1);
                if (format == Format.CSV && number == 1) {
                    if (!raw.strip().equals(CsvEventReader.HEADER)) throw new IllegalArgumentException("Unexpected CSV header");
                    continue;
                }
                if (raw.isBlank() || (format == Format.CSV && raw.stripLeading().startsWith("#"))) continue;
                SecurityEvent event;
                try {
                    event = format == Format.CSV ? CsvEventReader.parse(raw) : JsonEvents.parse(raw, format, number);
                } catch (RuntimeException | IOException ex) {
                    throw new IllegalArgumentException("Invalid " + format + " event at line " + number, ex);
                }
                if (event == null) skipped++;
                else visitor.accept(event);
            }
        }
        return new Source(HexFormat.of().formatHex(digest.digest()), skipped);
    }

    private static String line(BufferedReader reader, long number) throws IOException {
        StringBuilder result = new StringBuilder();
        int ch;
        while ((ch = reader.read()) != -1) {
            if (ch == '\n') break;
            if (ch == '\r') {
                reader.mark(1);
                if (reader.read() != '\n') reader.reset();
                break;
            }
            if (result.length() >= MAX_LINE) throw new IOException("Input line " + number + " exceeds 65536 characters");
            result.append((char) ch);
        }
        return ch == -1 && result.isEmpty() ? null : result.toString();
    }
}
