package dev.rizwan.tracelock.io;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Files;
import java.nio.file.Path;
import static org.junit.jupiter.api.Assertions.*;

class CsvEventReaderTest {
    @TempDir Path dir;
    @Test void parsesDocumentedCsv() throws Exception {
        Path file = dir.resolve("events.csv");
        Files.writeString(file, "timestamp,event_id,username,source_ip,type,success,detail\n"
                + "2026-01-01T00:00:00Z,e1,alice,203.0.113.9,LOGIN,false,bad password\n");
        var result = CsvEventReader.read(file);
        assertEquals(1, result.size()); assertEquals("alice", result.get(0).username());
        assertFalse(result.get(0).success());
    }
    @Test void rejectsUnknownHeader() throws Exception {
        Path file = dir.resolve("events.csv"); Files.writeString(file, "a,b,c\n1,2,3\n");
        assertThrows(IllegalArgumentException.class, () -> CsvEventReader.read(file));
    }

    @Test void visitorHandlesBomCrLfEscapedQuotesAndHashesOriginalBytes() throws Exception {
        Path path = dir.resolve("quoted.csv");
        String source = "\ufefftimestamp,event_id,username,source_ip,type,success,detail\r\n"
                + "2026-01-01T00:00:00Z,e1,alice,192.0.2.1,login,true,\"note, \"\"quoted\"\"\"\r";
        Files.writeString(path, source);
        var rows = new java.util.ArrayList<dev.rizwan.tracelock.model.SecurityEvent>();
        String digest = CsvEventReader.read(path, rows::add);
        assertEquals("note, \"quoted\"", rows.get(0).detail());
        byte[] expected = java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path));
        assertEquals(java.util.HexFormat.of().formatHex(expected), digest);
    }

    @Test void rejectsOversizeAndMalformedQuotedRows() throws Exception {
        Path path = dir.resolve("bad.csv");
        String header = "timestamp,event_id,username,source_ip,type,success,detail\n";
        Files.writeString(path, header + "x".repeat(65537));
        assertThrows(java.io.IOException.class, () -> CsvEventReader.read(path));
        for (String line : new String[]{"wrong", "a,b,c,d,e,f,\"open", "a,b,c,d,e,f,\"closed\"tail"}) {
            Files.writeString(path, header + line);
            assertTrue(assertThrows(IllegalArgumentException.class, () -> CsvEventReader.read(path))
                    .getMessage().contains("line 2"));
        }
    }
}
