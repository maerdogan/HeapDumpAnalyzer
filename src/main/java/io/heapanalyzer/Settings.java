package io.heapanalyzer;

import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/**
 * The application's settings, all kept in $CATALINA_BASE/conf/heap-analyzer/settings.properties (another file with the system
 * property heap.analyzer.settings). They win over system properties and environment variables, which are only a fallback. The file is
 * read again whenever it changes, so a change made on the settings page or in the file by hand takes effect without restarting Tomcat.
 */
final class Settings {
    private Settings() {}

    /** Every setting; all of them can be changed online. */
    static final List<String> EDITABLE = List.of("HEAP_ANALYZER_INBOX", "HEAP_ANALYZER_ROOTS", "HEAP_ANALYZER_DUMP_DAYS",
            "HEAP_ANALYZER_RESULT_DAYS", "HEAP_ANALYZER_DATA", "HEAP_ANALYZER_XMX", "HEAP_ANALYZER_THREADS", "HEAP_ANALYZER_OPENCODE");

    private static final Object LOCK = new Object();
    private static Properties cached = new Properties();
    private static Path cachedPath;
    private static long cachedStamp = Long.MIN_VALUE, checked;

    /** The settings file; it does not depend on any setting it holds. */
    static Path file() {
        String v = startup("HEAP_ANALYZER_SETTINGS");
        if (v != null) return Path.of(v).toAbsolutePath().normalize();
        String base = System.getProperty("catalina.base", System.getProperty("user.dir"));
        return Path.of(base, "conf", "heap-analyzer", "settings.properties");
    }

    /** The system property or environment variable, as set when Tomcat started. */
    static String startup(String name) {
        String v = System.getProperty(name.toLowerCase(Locale.ROOT).replace('_', '.'));
        if (v == null || v.isBlank()) v = System.getenv(name);
        return v == null || v.isBlank() ? null : v.trim();
    }

    /** The value saved online, or null. */
    static String saved(String name) {
        String v = props().getProperty(name);
        return v == null || v.isBlank() ? null : v.trim();
    }

    /** The value in effect: saved online, then an environment variable or system property, then the fallback. */
    static String get(String name, String fallback) {
        String v = EDITABLE.contains(name) ? saved(name) : null;
        if (v == null) v = startup(name);
        return v == null ? fallback : v;
    }

    /** Where the value in effect comes from. */
    static String source(String name) {
        if (EDITABLE.contains(name) && saved(name) != null) return "file";
        return startup(name) != null ? "env" : "default";
    }

    /** The file as it is now; read again at most once a second, and only when it has changed. */
    private static Properties props() {
        synchronized (LOCK) {
            long now = System.currentTimeMillis();
            Path p = file();
            if (now - checked < 1000 && p.equals(cachedPath)) return cached;
            checked = now;
            long stamp;
            try { stamp = Files.getLastModifiedTime(p).toMillis() ^ Files.size(p); } catch (IOException e) { stamp = -1; }
            if (stamp != cachedStamp || !p.equals(cachedPath)) {
                Properties np = new Properties();
                if (stamp != -1) {
                    try (Reader r = Files.newBufferedReader(p, StandardCharsets.UTF_8)) { np.load(r); } catch (IOException e) { /* unreadable: as if empty */ }
                }
                cached = np; cachedPath = p; cachedStamp = stamp;
            }
            return cached;
        }
    }

    static final class Bad extends Exception {
        Bad(String m) { super(m); }
    }

    /** Checks and saves the given values; an empty value removes the setting, so the environment or the default applies again. */
    static void save(Map<String, String> values) throws Bad, IOException {
        Properties np = new Properties();
        np.putAll(props());
        for (String k : EDITABLE) {
            if (!values.containsKey(k)) continue;
            String v = values.get(k) == null ? "" : values.get(k).trim();
            if (v.isEmpty()) { np.remove(k); continue; }
            check(k, v);
            np.setProperty(k, v);
        }
        Path p = file();
        Files.createDirectories(p.getParent());
        Path tmp = p.resolveSibling(".settings.properties.tmp");
        try (Writer w = Files.newBufferedWriter(tmp, StandardCharsets.UTF_8)) {
            np.store(w, " Heap Analyzer settings: changed on the settings page or by hand; read again on change, no restart needed");
        }
        Files.move(tmp, p, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        synchronized (LOCK) { checked = 0; cachedStamp = Long.MIN_VALUE; }
    }

    private static void check(String k, String v) throws Bad {
        switch (k) {
            case "HEAP_ANALYZER_INBOX", "HEAP_ANALYZER_DATA", "HEAP_ANALYZER_OPENCODE" -> absolute(k, v);
            case "HEAP_ANALYZER_ROOTS" -> { for (String s : v.split("[:,]")) if (!s.isBlank()) absolute(k, s.trim()); }
            case "HEAP_ANALYZER_DUMP_DAYS", "HEAP_ANALYZER_RESULT_DAYS" -> number(k, v, 0, 36500);
            case "HEAP_ANALYZER_THREADS" -> number(k, v, 1, 256);
            case "HEAP_ANALYZER_XMX" -> { if (!v.matches("[1-9][0-9]*[kKmMgGtT]?")) throw new Bad(k + ": 2g, 8g, 4096m gibi bir değer olmalı."); }
            default -> throw new Bad(k + " burada değiştirilemez.");
        }
    }

    private static void absolute(String k, String v) throws Bad {
        try {
            if (!Path.of(v).isAbsolute()) throw new Bad(k + ": tam yol olmalı (/ ile başlayan): " + v);
        } catch (InvalidPathException e) {
            throw new Bad(k + ": geçersiz yol: " + v);
        }
    }

    private static void number(String k, String v, int min, int max) throws Bad {
        try {
            int n = Integer.parseInt(v);
            if (n < min || n > max) throw new Bad(k + ": " + min + " ile " + max + " arasında olmalı.");
        } catch (NumberFormatException e) {
            throw new Bad(k + ": sayı olmalı.");
        }
    }
}
