package io.heapanalyzer;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.*;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Stream;

/**
 * The analyses: one folder each under the data folder, run one at a time, each in a JVM of its own started from the classes of this
 * web application. Tomcat's own heap stays small; the analysis JVM gives all its memory back to the system when it exits.
 */
final class Jobs {
    private static final Logger LOG = Logger.getLogger(Jobs.class.getName());
    private Jobs() {}

    static Path classes;
    private static final ExecutorService QUEUE = Executors.newSingleThreadExecutor(r -> { Thread t = new Thread(r, "heap-analysis"); t.setDaemon(true); return t; });
    private static final Map<String, Process> RUNNING = new ConcurrentHashMap<>();
    private static final Set<String> QUEUED = ConcurrentHashMap.newKeySet();
    private static final Set<String> STOPPED = ConcurrentHashMap.newKeySet();

    static String setting(String name, String fallback) {
        String v = System.getProperty(name.toLowerCase(Locale.ROOT).replace('_', '.'));
        if (v == null || v.isBlank()) v = System.getenv(name);
        return v == null || v.isBlank() ? fallback : v.trim();
    }

    /** HEAP_ANALYZER_INBOX; when it is not set, the dumps folder in the folder the JVM was started in. */
    static Path inbox() {
        String v = setting("HEAP_ANALYZER_INBOX", "");
        Path p = v.isEmpty() ? Path.of(System.getProperty("user.dir"), "dumps") : Path.of(v);
        return p.toAbsolutePath().normalize();
    }

    /** Creates the inbox, readable only by this user and its group, when it is not there yet. */
    static void prepare() {
        Path in = inbox();
        if (Files.isDirectory(in)) { Remote.clean(); return; }
        try {
            Files.createDirectories(in.getParent());
            try {
                Files.createDirectory(in, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwxr-x---")));
            } catch (UnsupportedOperationException e) {
                Files.createDirectory(in);
            }
            LOG.info("heap-analyzer inbox created: " + in);
        } catch (IOException e) {
            LOG.log(Level.WARNING, "heap-analyzer inbox " + in + " could not be created", e);
        }
    }

    /** Days an inbox dump is kept before the daily cleanup deletes it; 0 keeps it. */
    static int dumpDays() { return days("HEAP_ANALYZER_DUMP_DAYS", 7); }

    /** Days an analysis is kept; 0 keeps it. */
    static int resultDays() { return days("HEAP_ANALYZER_RESULT_DAYS", 30); }

    private static int days(String name, int fallback) {
        try { return Math.max(0, Integer.parseInt(setting(name, String.valueOf(fallback)))); } catch (NumberFormatException e) { return fallback; }
    }

    private static final long DAY = 24L * 3600 * 1000;

    /** When the file came into the inbox: a copy that kept its old date (scp -p) still counts from when it arrived. */
    static long arrived(Path p) throws IOException {
        long m = Files.getLastModifiedTime(p, LinkOption.NOFOLLOW_LINKS).toMillis();
        try {
            Object c = Files.getAttribute(p, "unix:ctime", LinkOption.NOFOLLOW_LINKS);
            if (c instanceof FileTime t) m = Math.max(m, t.toMillis());
        } catch (UnsupportedOperationException | IllegalArgumentException ignored) {
            // not a unix file system: the modification time is all there is
        }
        return m;
    }

    /** When the daily cleanup deletes this inbox dump; 0 when it is kept. */
    static long dumpExpires(long arrived) { return dumpDays() == 0 ? 0 : arrived + dumpDays() * DAY; }

    /** When the daily cleanup deletes this analysis; 0 when it is kept. */
    static long resultExpires(long created) { return resultDays() == 0 ? 0 : created + resultDays() * DAY; }

    private static final ScheduledExecutorService CLEANER = Executors.newSingleThreadScheduledExecutor(r -> { Thread t = new Thread(r, "heap-cleanup"); t.setDaemon(true); return t; });

    /** Runs the cleanup a minute after start, then once a day. */
    static void startCleanup() {
        CLEANER.scheduleAtFixedRate(() -> {
            try { cleanup(System.currentTimeMillis()); } catch (Throwable t) { LOG.log(Level.WARNING, "heap-analyzer cleanup failed", t); }
        }, 1, 24 * 60, TimeUnit.MINUTES);
    }

    /**
     * Deletes the inbox dumps and unfinished uploads older than {@link #dumpDays()} and the analyses older than {@link #resultDays()}.
     * A dump an analysis is reading is left for the next day. Files outside the inbox are never deleted.
     */
    static void cleanup(long now) throws IOException {
        if (dumpDays() > 0) {
            Path in = inbox();
            if (Files.isDirectory(in)) {
                for (Dump d : dumps()) {
                    Path p = in.resolve(d.name());
                    if (now >= dumpExpires(d.arrived()) && deleteDump(p)) LOG.info("heap-analyzer: deleted " + p + " (" + dumpDays() + " days in the inbox)");
                }
                for (Uploads.Partial u : Uploads.partials())
                    if (now >= dumpExpires(u.modified())) { Uploads.cancel(u.name(), u.size()); LOG.info("heap-analyzer: deleted unfinished upload " + u.name()); }
            }
        }
        if (resultDays() > 0) {
            for (String id : ids()) {
                if (active(id)) continue;
                Map<String, Object> meta = json(dir(id).resolve("meta.json"));
                long created = meta != null && meta.get("created") instanceof Number n ? n.longValue() : Files.getLastModifiedTime(dir(id)).toMillis();
                if (now >= resultExpires(created)) { delete(id); LOG.info("heap-analyzer: deleted analysis " + id + " (" + resultDays() + " days old)"); }
            }
        }
    }

    static Path data() {
        String base = System.getProperty("catalina.base", System.getProperty("java.io.tmpdir"));
        return Path.of(setting("HEAP_ANALYZER_DATA", base + "/data/heap-analyzer"));
    }

    static String xmx() { return setting("HEAP_ANALYZER_XMX", "2g"); }

    static int readers() {
        try { return Integer.parseInt(setting("HEAP_ANALYZER_THREADS", "")); } catch (NumberFormatException e) { return Math.min(8, Runtime.getRuntime().availableProcessors()); }
    }

    record Dump(String name, long size, long modified, long arrived, boolean settling) {}

    /** Subfolders of the inbox a dump may sit in, below the inbox itself. */
    static final int INBOX_DEPTH = 4;

    /**
     * The .hprof files in the inbox and its subfolders, named by their path below the inbox (test/abc.hprof). Hidden files and folders
     * and links are left out. A file changed in the last 15 seconds may still be copying.
     */
    static List<Dump> dumps() throws IOException {
        Path in = inbox();
        List<Dump> out = new ArrayList<>();
        if (!Files.isDirectory(in)) return out;
        long now = System.currentTimeMillis();
        try (Stream<Path> s = Files.walk(in, INBOX_DEPTH + 1)) {
            for (Path p : (Iterable<Path>) s::iterator) {
                String n = in.relativize(p).toString().replace('\\', '/');
                if (!n.toLowerCase(Locale.ROOT).endsWith(".hprof") || n.startsWith(".") || n.contains("/.") || !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) continue;
                long m = Files.getLastModifiedTime(p).toMillis();
                out.add(new Dump(n, Files.size(p), m, arrived(p), now - m < 15_000));
            }
        } catch (UncheckedIOException e) {
            // a folder went away while it was listed: show what was found
        }
        out.sort(Comparator.comparingLong(Dump::modified).reversed());
        return out;
    }

    /** The inbox file of this name (a path below the inbox, such as test/abc.hprof); null for anything else, such as a path that leads out of it. */
    static Path dump(String name) {
        Path p = below(name);
        if (p == null || !name.toLowerCase(Locale.ROOT).endsWith(".hprof") || !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) return null;
        try {
            // no link on the way may lead out of the inbox
            if (!p.getParent().toRealPath().startsWith(inbox().toRealPath())) return null;
        } catch (IOException e) {
            return null;
        }
        return p;
    }

    /** The path below the inbox a relative name stands for: plain segments only, no hidden ones, at most INBOX_DEPTH folders. */
    static Path below(String name) {
        if (name == null || name.isEmpty() || name.contains("\\") || name.startsWith("/")) return null;
        String[] seg = name.split("/", -1);
        if (seg.length > INBOX_DEPTH + 1) return null;
        for (String x : seg) if (x.isEmpty() || x.startsWith(".") || !x.matches("[A-Za-z0-9._-]+")) return null;
        Path in = inbox(), p = in.resolve(name).normalize();
        return p.startsWith(in) && !p.equals(in) ? p : null;
    }

    /** Deletes an inbox dump unless an analysis is reading it; false when it is in use. */
    static boolean deleteDump(Path dump) throws IOException {
        for (String id : new ArrayList<>(RUNNING.keySet())) if (usedBy(id, dump)) return false;
        for (String id : new ArrayList<>(QUEUED)) if (usedBy(id, dump)) return false;
        Files.deleteIfExists(dump);
        // a subfolder left empty goes too
        Path in = inbox();
        for (Path d = dump.getParent(); d != null && !d.equals(in) && d.startsWith(in); d = d.getParent()) {
            try (Stream<Path> s = Files.list(d)) { if (s.findAny().isPresent()) break; }
            Files.deleteIfExists(d);
        }
        return true;
    }

    private static boolean usedBy(String id, Path dump) {
        Map<String, Object> m = json(dir(id).resolve("meta.json"));
        return m != null && dump.toString().equals(m.get("path"));
    }

    // ---------------------------------------------------------------- dumps elsewhere on the server

    /** The folders whose .hprof files may be analysed where they are: HEAP_ANALYZER_ROOTS, separated by ':' or ','; the inbox by default. */
    static List<Path> roots() {
        List<Path> out = new ArrayList<>();
        String v = setting("HEAP_ANALYZER_ROOTS", "");
        if (v.isEmpty()) {
            out.add(inbox());
        } else {
            for (String s : v.split("[:,]")) if (!s.isBlank()) out.add(Path.of(s.trim()).toAbsolutePath().normalize());
        }
        return out;
    }

    private static Path real(String s) {
        if (s == null || s.isBlank()) return null;
        try {
            Path p = Path.of(s.trim());
            return p.isAbsolute() ? p.toRealPath() : null;
        } catch (IOException | InvalidPathException e) {
            return null;
        }
    }

    /** The root this real path lies under, or null. */
    static Path rootOf(Path real) {
        Path best = null;
        for (Path r : roots()) {
            Path rr = real(r.toString());
            if (rr != null && real.startsWith(rr) && (best == null || rr.getNameCount() > best.getNameCount())) best = rr;
        }
        return best;
    }

    /** True when the folder belongs to root (uid 0); also when its owner cannot be read. */
    static boolean rootOwned(Path dir) {
        try {
            return ((Number) Files.getAttribute(dir, "unix:uid")).intValue() == 0;
        } catch (UnsupportedOperationException | IllegalArgumentException e) {
            try { return "root".equals(Files.getOwner(dir).getName()); } catch (IOException | UnsupportedOperationException x) { return true; }
        } catch (IOException | RuntimeException e) {
            return true;
        }
    }

    /** True when this folder, or one between it and its root, belongs to root: such folders are not opened. */
    static boolean locked(Path dir, Path root) {
        for (Path d = dir; d != null && d.startsWith(root); d = d.getParent()) if (rootOwned(d)) return true;
        return false;
    }

    /** A folder under one of the roots, links resolved, with no root-owned folder on the way; null for anything else. */
    static Path serverDir(String s) {
        Path p = real(s);
        if (p == null || !Files.isDirectory(p)) return null;
        Path root = rootOf(p);
        return root != null && !locked(p, root) ? p : null;
    }

    /** A .hprof file under one of the roots, links resolved, in no root-owned folder; null for anything else. */
    static Path serverDump(String s) {
        Path p = real(s);
        if (p == null || !Files.isRegularFile(p) || !p.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".hprof")) return null;
        Path root = rootOf(p);
        return root != null && !locked(p.getParent(), root) ? p : null;
    }

    record Entry(String name, Path path, boolean dir, boolean locked, long size, long modified) {}

    /** The subfolders and dump files of a folder: folders by name first, then files newest first. */
    static List<Entry> list(Path dir) {
        List<Entry> dirs = new ArrayList<>(), files = new ArrayList<>();
        try (Stream<Path> s = Files.list(dir)) {
            for (Path p : (Iterable<Path>) s::iterator) {
                String n = p.getFileName().toString(), l = n.toLowerCase(Locale.ROOT);
                if (n.startsWith(".")) continue;
                try {
                    if (Files.isDirectory(p)) { if (Files.isReadable(p)) dirs.add(new Entry(n, p, true, rootOwned(p.toRealPath()), 0, 0)); }
                    else if (l.endsWith(".hprof") || l.endsWith(".hprof.gz") || l.endsWith(".hprof.zip"))
                        files.add(new Entry(n, p, false, false, Files.size(p), Files.getLastModifiedTime(p).toMillis()));
                } catch (IOException ignored) {
                    // gone or unreadable: leave it out
                }
                if (dirs.size() + files.size() >= 1000) break;
            }
        } catch (IOException | UncheckedIOException e) {
            return List.of();
        }
        dirs.sort(Comparator.comparing(Entry::name, String.CASE_INSENSITIVE_ORDER));
        files.sort(Comparator.comparingLong(Entry::modified).reversed());
        dirs.addAll(files);
        return dirs;
    }

    static boolean validId(String id) { return id != null && id.matches("[0-9]{8}-[0-9]{6}-[A-Za-z0-9._-]{1,80}"); }

    static Path dir(String id) { return data().resolve("analyses").resolve(id); }

    static String start(Path dump, boolean mask) throws IOException {
        String base = dump.getFileName().toString().replaceAll("(?i)\\.hprof$", "").replaceAll("[^A-Za-z0-9._-]", "_");
        if (base.length() > 60) base = base.substring(0, 60);
        String id = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")) + "-" + base;
        Path dir = dir(id);
        Files.createDirectories(dir);
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("id", id);
        meta.put("file", dump.getFileName().toString());
        meta.put("path", dump.toString());
        meta.put("size", Files.size(dump));
        meta.put("created", System.currentTimeMillis());
        meta.put("mask", mask);
        meta.put("xmx", xmx());
        Main.write(dir.resolve("meta.json"), Json.write(meta));
        QUEUED.add(id);
        QUEUE.submit(() -> run(id, dump, mask));
        return id;
    }

    private static void run(String id, Path dump, boolean mask) {
        // the id leaves QUEUED only once the process is in RUNNING, so a page never sees it in neither
        if (STOPPED.contains(id)) { QUEUED.remove(id); return; }
        Path dir = dir(id);
        if (classes == null) { fail(dir, "Uygulama sınıfları bulunamadı (WAR açılmamış)."); QUEUED.remove(id); return; }
        List<String> cmd = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-Xms64m", "-Xmx" + xmx(), "-XX:+UseParallelGC", "-XX:+ExitOnOutOfMemoryError", "-Dfile.encoding=UTF-8",
                "-cp", classes.toString(), "io.heapanalyzer.Main", dump.toString(), dir.toString(), "--threads", String.valueOf(readers())));
        if (mask) cmd.add("--mask");
        try {
            Process p = new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(dir.resolve("stdout.log").toFile()).start();
            RUNNING.put(id, p);
            QUEUED.remove(id);
            int code = p.waitFor();
            if (code != 0 && !STOPPED.contains(id) && !Files.exists(dir.resolve("error.txt")))
                fail(dir, code == 3 ? "Analiz belleği yetmedi (-Xmx" + xmx() + "). HEAP_ANALYZER_XMX değerini artırın." : "Analiz süreci " + code + " koduyla bitti.");
        } catch (IOException e) {
            LOG.log(Level.WARNING, "heap analysis " + id + " could not start", e);
            fail(dir, "Analiz başlatılamadı: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            QUEUED.remove(id);
            RUNNING.remove(id);
        }
    }

    private static void fail(Path dir, String why) {
        Main.write(dir.resolve("progress.json"), Json.write(Map.of("state", "failed", "error", why, "phase", "", "percent", 0.0)));
    }

    static void stop(String id) {
        STOPPED.add(id);
        Process p = RUNNING.get(id);
        if (p != null) { p.descendants().forEach(ProcessHandle::destroyForcibly); p.destroyForcibly(); }
        Main.write(dir(id).resolve("progress.json"), Json.write(Map.of("state", "stopped", "phase", "Durduruldu", "percent", 0.0)));
    }

    static void delete(String id) throws IOException {
        if (RUNNING.containsKey(id) || QUEUED.contains(id)) return;
        Path d = dir(id);
        if (!Files.isDirectory(d)) return;
        try (Stream<Path> s = Files.walk(d)) {
            for (Path p : s.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
        }
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> json(Path p) {
        try { return Files.exists(p) ? (Map<String, Object>) Json.parse(Files.readString(p, StandardCharsets.UTF_8)) : null; }
        catch (IOException | RuntimeException e) { return null; }
    }

    /** queued, running, done, failed, stopped, or interrupted when the analysis JVM went away with Tomcat. */
    static String state(String id) {
        if (QUEUED.contains(id)) return "queued";
        Map<String, Object> pr = json(dir(id).resolve("progress.json"));
        String s = pr == null ? (RUNNING.containsKey(id) ? "running" : "interrupted") : String.valueOf(pr.get("state"));
        if ("running".equals(s) && !RUNNING.containsKey(id)) return "interrupted";
        return s;
    }

    static boolean active(String id) { return QUEUED.contains(id) || RUNNING.containsKey(id); }

    static int activeCount() {
        Set<String> s = new HashSet<>(QUEUED);
        s.addAll(RUNNING.keySet());
        return s.size();
    }

    static List<String> ids() throws IOException {
        Path a = data().resolve("analyses");
        List<String> out = new ArrayList<>();
        if (!Files.isDirectory(a)) return out;
        try (Stream<Path> s = Files.list(a)) { s.map(p -> p.getFileName().toString()).filter(Jobs::validId).forEach(out::add); }
        out.sort(Comparator.reverseOrder());
        return out;
    }

    static void shutdown() {
        for (String id : new ArrayList<>(RUNNING.keySet())) stop(id);
        QUEUE.shutdownNow();
        CLEANER.shutdownNow();
        Remote.shutdown();
    }
}
