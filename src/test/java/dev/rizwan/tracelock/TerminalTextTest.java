package dev.rizwan.tracelock;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class TerminalTextTest {
    @Test
    void makesControlAndDirectionCharactersVisible() {
        assertEquals("గో<U+001B>[2J<U+009B>2J<U+202E>file<U+000A>",
                TraceLock.terminalText("గో\u001b[2J\u009b2J\u202efile\n"));
    }
}
