package dev.rizwan.tracelock.audit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;
import java.nio.file.*;
import java.util.Arrays;
import static org.junit.jupiter.api.Assertions.*;

class JournalFileTest {
    @TempDir Path dir;
    @Test void roundTripWithExternalHeadAndExclusiveDestination() throws Exception {
        var journal = new HashChainJournal();
        journal.append("analysis\nసాక్ష్యం");
        journal.append("analysis end");
        Path path = dir.resolve("case.tlj");
        var saved = JournalFile.write(path, journal);
        assertEquals(2, saved.entries());
        assertEquals(saved, JournalFile.verify(path, saved.head()));
        assertThrows(FileAlreadyExistsException.class, () -> JournalFile.write(path, journal));
        assertThrows(IOException.class, () -> JournalFile.verify(path, "0".repeat(64)));
        var other = new HashChainJournal();
        other.append("different case");
        Path otherFile = dir.resolve("other.tlj");
        JournalFile.write(otherFile, other);
        assertThrows(IOException.class, () -> JournalFile.verify(otherFile, saved.head()));
    }

    @Test void rejectsHeaderPayloadLinkLengthTruncationAndTrailingBytes() throws Exception {
        var journal = new HashChainJournal();
        journal.append("first");
        journal.append("second");
        Path path = dir.resolve("case.tlj");
        JournalFile.write(path, journal);
        byte[] valid = Files.readAllBytes(path);
        for (int at : new int[] {0, 7, 8, 12, 44, 48, valid.length - 1}) {
            byte[] damaged = valid.clone();
            damaged[at] ^= 1;
            Files.write(path, damaged);
            assertThrows(IOException.class, () -> JournalFile.verify(path, null));
        }
        for (int length : new int[] {0, valid.length - 1, valid.length + 1}) {
            Files.write(path, Arrays.copyOf(valid, length));
            assertThrows(IOException.class, () -> JournalFile.verify(path, null));
        }
    }

    @Test void failedExportPublishesNoDestination() {
        var journal = new HashChainJournal();
        journal.append("x".repeat((1 << 20) + 1));
        Path path = dir.resolve("large.tlj");
        assertThrows(IOException.class, () -> JournalFile.write(path, journal));
        assertFalse(Files.exists(path));
    }
}
