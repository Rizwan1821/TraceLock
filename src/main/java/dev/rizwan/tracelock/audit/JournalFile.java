package dev.rizwan.tracelock.audit;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;

/** Versioned local evidence export. A trusted head stored elsewhere detects chain replacement. */
public final class JournalFile {
    private static final int MAGIC = 0x544c4a31; // TLJ1
    private static final int MAX_ENTRIES = 100_000;
    private static final int MAX_PAYLOAD = 1 << 20;
    private static final long MAX_BYTES = 64L << 20;
    private static final HexFormat HEX = HexFormat.of();

    private JournalFile() {}

    public record Summary(int entries, String head) {}

    public static Summary write(Path destination, HashChainJournal journal) throws IOException {
        var entries = journal.entries();
        if (entries.isEmpty() || entries.size() > MAX_ENTRIES) throw new IOException("Invalid journal entry count");
        Path stage = Files.createTempFile(destination.toAbsolutePath().getParent(), ".tracelock-", ".tmp");
        try {
            long bytes = 8;
            try (var file = new FileOutputStream(stage.toFile());
                 var out = new DataOutputStream(new BufferedOutputStream(file))) {
                out.writeInt(MAGIC);
                out.writeInt(entries.size());
                for (var entry : entries) {
                    byte[] payload = entry.payload().getBytes(StandardCharsets.UTF_8);
                    bytes += 72L + payload.length;
                    if (payload.length > MAX_PAYLOAD || bytes > MAX_BYTES) throw new IOException("Journal exceeds export limit");
                    out.writeInt(entry.sequence());
                    out.write(HEX.parseHex(entry.previousHash()));
                    out.writeInt(payload.length);
                    out.write(payload);
                    out.write(HEX.parseHex(entry.hash()));
                }
                out.flush();
                file.getFD().sync();
            }
            var summary = verify(stage, entries.get(entries.size() - 1).hash());
            Files.createLink(destination, stage);
            return summary;
        } finally {
            Files.deleteIfExists(stage);
        }
    }

    public static Summary verify(Path path, String expectedHead) throws IOException {
        if (expectedHead != null && !expectedHead.matches("[0-9a-f]{64}")) throw new IOException("Invalid expected head");
        if (Files.size(path) > MAX_BYTES) throw new IOException("Journal exceeds verification limit");
        try (var in = new DataInputStream(new BufferedInputStream(Files.newInputStream(path)))) {
            if (in.readInt() != MAGIC) throw new IOException("Unknown journal format");
            int count = in.readInt();
            if (count < 1 || count > MAX_ENTRIES) throw new IOException("Invalid journal entry count");
            String previous = HashChainJournal.GENESIS;
            long consumed = 8;
            for (int sequence = 1; sequence <= count; sequence++) {
                if (in.readInt() != sequence) throw new IOException("Invalid journal sequence at entry " + sequence);
                byte[] link = new byte[32];
                in.readFully(link);
                if (!HEX.formatHex(link).equals(previous)) throw new IOException("Broken chain at entry " + sequence);
                int length = in.readInt();
                consumed += 72L + length;
                if (length < 1 || length > MAX_PAYLOAD || consumed > MAX_BYTES) throw new IOException("Invalid journal payload size");
                byte[] raw = new byte[length];
                in.readFully(raw);
                String payload = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString();
                String computed = HashChainJournal.entryHash(sequence, previous, payload);
                in.readFully(link);
                if (!HEX.formatHex(link).equals(computed)) throw new IOException("Digest mismatch at entry " + sequence);
                previous = computed;
            }
            if (in.read() != -1) throw new IOException("Unexpected trailing journal data");
            if (expectedHead != null && !expectedHead.equals(previous)) throw new IOException("Trusted journal head mismatch");
            return new Summary(count, previous);
        } catch (EOFException ex) {
            throw new IOException("Truncated journal", ex);
        }
    }
}
