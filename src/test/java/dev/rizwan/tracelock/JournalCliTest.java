package dev.rizwan.tracelock;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Files;
import java.nio.file.Path;
import static org.junit.jupiter.api.Assertions.*;

class JournalCliTest {
    @TempDir Path dir;
    @Test void normalInvestigationPublishesHashOfConsumedInputAndVerifiesOffline() throws Exception {
        Path csv = dir.resolve("events.csv"), journal = dir.resolve("case.tlj");
        Files.writeString(csv, "timestamp,event_id,username,source_ip,type,success,detail\n"
                + "2026-01-01T00:00:00Z,e1,operator,192.0.2.1,LOGIN,true,fixture\n");
        TraceLock.run(csv, journal);
        var check = dev.rizwan.tracelock.audit.JournalFile.verify(journal, null);
        assertEquals(2, check.entries());
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(csv));
        String bytes = new String(Files.readAllBytes(journal), java.nio.charset.StandardCharsets.ISO_8859_1);
        assertTrue(bytes.contains("source_sha256=" + java.util.HexFormat.of().formatHex(digest)));
        Files.delete(csv);
        TraceLock.main(new String[]{"verify-journal", journal.toString(), "--expect-head", check.head()});
    }

    @Test void sampleInvestigationRunsThroughOriginalAndJournalEntryPoints() throws Exception {
        Path csv = Path.of("data", "sample-events.csv");
        TraceLock.main(new String[]{"--help"});
        TraceLock.main(new String[]{csv.toString()});
        Path journal = dir.resolve("sample.tlj");
        TraceLock.main(new String[]{csv.toString(), "--journal", journal.toString()});
        assertEquals(4, dev.rizwan.tracelock.audit.JournalFile.verify(journal, null).entries());
    }
}
