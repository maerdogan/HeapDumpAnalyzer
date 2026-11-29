package io.heapanalyzer;

import java.util.Locale;

/** Byte sizes and counts as people read them; free of the servlet API, so the analysis JVM can use it too. */
final class Fmt {
    private Fmt() {}

    static String bytes(long n) {
        if (n >= 1L << 30) return String.format(Locale.ROOT, "%.1f GB", n / (double) (1L << 30));
        if (n >= 1L << 20) return String.format(Locale.ROOT, "%.1f MB", n / (double) (1L << 20));
        if (n >= 1L << 10) return String.format(Locale.ROOT, "%.1f KB", n / 1024.0);
        return n + " B";
    }

    static String count(long n) { return String.format(Locale.forLanguageTag("tr"), "%,d", n); }
}
