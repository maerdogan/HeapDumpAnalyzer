package io.heapanalyzer;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.*;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Fetches a dump from another server over SSH (scp, the system's OpenSSH) with a user name and password, into the inbox.
 * The password is handed to ssh through SSH_ASKPASS and an environment variable of the ssh process only: it is never written
 * to disk, never put on a command line and dropped once the copy has started. The file is copied as a hidden
 * {@code .<name>.<id>.remote} file and renamed to {@code <name>} when it is complete and checked.
 */
final class Remote {
    private static final Logger LOG = Logger.getLogger(Remote.class.getName());
    private Remote() {}

    private static final Pattern HOST = Pattern.compile("[A-Za-z0-9][A-Za-z0-9.-]{0,252}");
    private static final Pattern USER = Pattern.compile("[A-Za-z0-9._][A-Za-z0-9._@-]{0,63}");
    private static final Pattern PART = Pattern.compile("\\..+\\.[0-9]{6}-[0-9]+\\.remote");

    /**
     * The name a fetched dump is kept under, below the inbox: test-dumps/abc.hprof makes the folder test-dumps. Each part keeps letters,
     * digits, dot, dash and underscore; .hprof is added when missing; null when nothing usable is left or it has too many folders.
     */
    static String relName(String raw) {
        if (raw == null) return null;
        String[] in = raw.trim().replace('\\', '/').split("/+");
        List<String> seg = new ArrayList<>();
        for (String x : in) {
            String c = x.trim().replaceAll("[^A-Za-z0-9._-]", "_").replaceAll("^[.]+", "");
            if (!c.isEmpty()) seg.add(c.length() > 120 ? c.substring(0, 120) : c);
        }
        if (seg.isEmpty() || seg.size() > Jobs.INBOX_DEPTH + 1) return null;
        String last = seg.get(seg.size() - 1);
        if (!last.toLowerCase(Locale.ROOT).endsWith(".hprof")) last += ".hprof";
        if (last.equalsIgnoreCase(".hprof")) return null;
        seg.set(seg.size() - 1, last);
        return String.join("/", seg);
    }
    private static final ExecutorService POOL = Executors.newFixedThreadPool(2, r -> { Thread t = new Thread(r, "heap-remote"); t.setDaemon(true); return t; });
    private static final Map<String, Transfer> ALL = new ConcurrentHashMap<>();
    private static int seq;

    static final class Transfer {
        final String id, host, user, path, name;
        final int port;
        final boolean start, mask;
        final long started = System.currentTimeMillis();
        volatile String pass;
        volatile String state = "connecting"; // connecting, copying, checking, done, failed, cancelled
        volatile String error, analysis;
        volatile long size = -1, ended;
        volatile Process proc;
        final Path part;

        Transfer(String id, String host, int port, String user, String pass, String path, String name, boolean start, boolean mask) {
            this.id = id; this.host = host; this.port = port; this.user = user; this.pass = pass; this.path = path; this.name = name;
            this.start = start; this.mask = mask;
            Path target = Jobs.inbox().resolve(name);
            this.part = target.resolveSibling("." + target.getFileName() + "." + id + ".remote");
        }

        boolean active() { return state.equals("connecting") || state.equals("copying") || state.equals("checking"); }

        long done() {
            if (state.equals("done")) return size;
            try { return Files.exists(part) ? Files.size(part) : 0; } catch (IOException e) { return 0; }
        }

        String source() { return user + "@" + host + (port == 22 ? "" : ":" + port) + ":" + path; }
    }

    static List<Transfer> list() {
        List<Transfer> l = new ArrayList<>(ALL.values());
        l.sort(Comparator.comparingLong((Transfer t) -> t.started).reversed());
        return l;
    }

    static int activeCount() { return (int) ALL.values().stream().filter(Transfer::active).count(); }

    /** Checks the form and queues the copy; a refusal says what to fix. */
    static Transfer start(String host, String portText, String user, String pass, String path, String wanted, boolean start, boolean mask) throws Uploads.Bad {
        host = host == null ? "" : host.trim();
        user = user == null ? "" : user.trim();
        path = path == null ? "" : path.trim();
        if (!HOST.matcher(host).matches()) throw new Uploads.Bad(400, "Sunucu adı geçersiz. Ad ya da IPv4 adresi girin, ör. app01.ornek.local veya 10.0.0.15.");
        int port;
        try { port = portText == null || portText.isBlank() ? 22 : Integer.parseInt(portText.trim()); } catch (NumberFormatException e) { port = -1; }
        if (port < 1 || port > 65535) throw new Uploads.Bad(400, "Port 1 ile 65535 arasında olmalı.");
        if (!USER.matcher(user).matches()) throw new Uploads.Bad(400, "Kullanıcı adı geçersiz.");
        if (pass == null || pass.isEmpty()) throw new Uploads.Bad(400, "Şifre girin.");
        if (!path.startsWith("/") || path.length() > 1024 || path.chars().anyMatch(c -> c < 32 || c == 127) || path.endsWith("/"))
            throw new Uploads.Bad(400, "Dump dosyasının sunucudaki tam yolunu girin, ör. /var/dumps/java_pid1234.hprof.");
        String name = wanted == null || wanted.isBlank() ? Uploads.clean(path) : relName(wanted);
        if (name == null || Jobs.below(name) == null)
            throw new Uploads.Bad(400, "Kaydedilecek ad geçersiz. Bir dosya adı ya da en çok " + Jobs.INBOX_DEPTH + " klasörlü bir yol girin, ör. test-dumps/abc.hprof.");
        if (Files.exists(Jobs.inbox().resolve(name), LinkOption.NOFOLLOW_LINKS))
            throw new Uploads.Bad(409, "Gelen kutusunda " + name + " adında bir dosya zaten var. Önce onu silin ya da başka bir ad verin.");
        for (Transfer t : ALL.values()) if (t.active() && t.name.equals(name)) throw new Uploads.Bad(409, name + " zaten aktarılıyor.");
        String id;
        synchronized (Remote.class) { id = LocalDateTime.now().format(DateTimeFormatter.ofPattern("HHmmss")) + "-" + (++seq); }
        Transfer t = new Transfer(id, host, port, user, pass, path, name, start, mask);
        ALL.put(id, t);
        POOL.submit(() -> run(t));
        return t;
    }

    static void cancel(String id) {
        Transfer t = id == null ? null : ALL.get(id);
        if (t == null) return;
        if (t.active()) {
            t.state = "cancelled";
            t.ended = System.currentTimeMillis();
            Process p = t.proc;
            if (p != null) { p.descendants().forEach(ProcessHandle::destroyForcibly); p.destroyForcibly(); }
            try { Files.deleteIfExists(t.part); } catch (IOException ignored) { /* removed with the next start */ }
        } else {
            ALL.remove(id);
        }
    }

    /** Creates the folders below the inbox, readable only by this user and its group; a link on the way out of the inbox is refused. */
    private static void folders(Path dir) throws IOException {
        Path in = Jobs.inbox();
        Path cur = in;
        for (Path seg : in.relativize(dir)) {
            if (seg.toString().isEmpty()) continue;
            cur = cur.resolve(seg);
            if (Files.isSymbolicLink(cur)) throw new IOException(in.relativize(cur) + " bir bağlantı (link); kullanılamaz");
            if (!Files.exists(cur)) {
                try { Files.createDirectory(cur, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwxr-x---"))); }
                catch (UnsupportedOperationException e) { Files.createDirectory(cur); }
                catch (FileAlreadyExistsException ignored) { /* made at the same time */ }
            }
            if (!Files.isDirectory(cur, LinkOption.NOFOLLOW_LINKS)) throw new IOException(in.relativize(cur) + " bir klasör değil");
        }
    }

    /** Hidden copies left behind by a Tomcat that stopped in the middle of a copy. */
    static void clean() {
        Path in = Jobs.inbox();
        if (!Files.isDirectory(in)) return;
        try (Stream<Path> s = Files.walk(in, Jobs.INBOX_DEPTH + 1)) {
            for (Path p : (Iterable<Path>) s::iterator) if (PART.matcher(p.getFileName().toString()).matches()) Files.deleteIfExists(p);
        } catch (IOException e) {
            LOG.log(Level.WARNING, "heap-analyzer: unfinished remote copies could not be removed", e);
        }
    }

    static void shutdown() {
        for (Transfer t : ALL.values()) if (t.active()) cancel(t.id);
        POOL.shutdownNow();
    }

    // ---------------------------------------------------------------- the copy

    private static void run(Transfer t) {
        try {
            Path askpass = askpass();
            // 1. log in and read the size: this also tells a wrong password from a wrong path before anything is copied
            Result r = ssh(t, askpass, List.of("ssh", "-p", String.valueOf(t.port)), List.of(t.host, "stat -c %s -- " + quote(t.path) + " 2>/dev/null || wc -c < " + quote(t.path)), 60);
            if (t.state.equals("cancelled")) return;
            if (r.code == 255) { fail(t, explain(r.err, t)); return; }
            String out = r.out.trim();
            if (r.code != 0 || !out.matches("[0-9]{1,19}")) { fail(t, out.isEmpty() && r.err.isBlank() ? "Dosya sunucuda bulunamadı ya da okunamıyor: " + t.path : explain(r.err, t)); return; }
            t.size = Long.parseLong(out);
            if (t.size == 0) { fail(t, "Dosya boş."); return; }
            long free = Uploads.free();
            if (free >= 0 && t.size > free) { fail(t, "Diskte yer yok: " + Fmt.bytes(t.size) + " gerekli, " + Fmt.bytes(free) + " boş."); return; }

            // 2. copy
            t.state = "copying";
            folders(t.part.getParent());
            r = ssh(t, askpass, List.of("scp", "-q", "-P", String.valueOf(t.port)), List.of(t.host + ":" + t.path, t.part.toString()), 0);
            t.pass = null;
            if (t.state.equals("cancelled")) return;
            if (r.code != 0) { fail(t, explain(r.err, t)); return; }

            // 3. check and move into the inbox
            t.state = "checking";
            long got = Files.size(t.part);
            if (got != t.size) { fail(t, "Dosyanın tamamı gelmedi: " + Fmt.bytes(got) + " / " + Fmt.bytes(t.size) + "."); return; }
            String why = Uploads.header(t.part);
            if (why != null) { fail(t, why); return; }
            Path target = Jobs.inbox().resolve(t.name);
            try {
                Files.move(t.part, target);
            } catch (FileAlreadyExistsException e) {
                fail(t, "Gelen kutusunda " + t.name + " adında bir dosya zaten var.");
                return;
            }
            t.state = "done";
            t.ended = System.currentTimeMillis();
            LOG.info("heap-analyzer: fetched " + t.source() + " into " + target + " (" + t.size + " bytes)");
            if (t.start) t.analysis = Jobs.start(target, t.mask);
        } catch (IOException e) {
            fail(t, "Aktarım başlatılamadı: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            fail(t, "Aktarım durduruldu.");
        } finally {
            t.pass = null;
            t.proc = null;
        }
    }

    private static void fail(Transfer t, String why) {
        if (t.state.equals("cancelled")) return;
        t.state = "failed";
        t.error = why;
        t.ended = System.currentTimeMillis();
        try { Files.deleteIfExists(t.part); } catch (IOException ignored) { /* removed with the next start */ }
    }

    private record Result(int code, String out, String err) {}

    /** Runs ssh or scp with the password from SSH_ASKPASS; timeout in seconds, 0 for none. */
    private static Result ssh(Transfer t, Path askpass, List<String> head, List<String> tail, int timeout) throws IOException, InterruptedException {
        List<String> cmd = new ArrayList<>(head);
        cmd.addAll(List.of("-F", "/dev/null",
                "-o", "User=" + t.user,
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "UserKnownHostsFile=" + Jobs.data().resolve("known_hosts"),
                "-o", "PubkeyAuthentication=no",
                "-o", "PreferredAuthentications=password,keyboard-interactive",
                "-o", "NumberOfPasswordPrompts=1",
                "-o", "ConnectTimeout=20",
                "-o", "ServerAliveInterval=30",
                "-o", "ServerAliveCountMax=4",
                "-o", "LogLevel=ERROR",
                "--"));
        cmd.addAll(tail);
        ProcessBuilder pb = new ProcessBuilder(cmd).redirectInput(ProcessBuilder.Redirect.from(new java.io.File("/dev/null")));
        Map<String, String> env = pb.environment();
        env.put("SSH_ASKPASS", askpass.toString());
        env.put("SSH_ASKPASS_REQUIRE", "force");
        env.put("HEAP_ANALYZER_SSH_PASS", t.pass == null ? "" : t.pass);
        env.putIfAbsent("DISPLAY", ":0");
        Process p = pb.start();
        t.proc = p;
        CompletableFuture<String> out = read(p.getInputStream()), err = read(p.getErrorStream());
        if (timeout > 0 && !p.waitFor(timeout, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            return new Result(255, "", "Connection timed out");
        }
        int code = p.waitFor();
        return new Result(code, out.join(), err.join());
    }

    private static CompletableFuture<String> read(InputStream in) {
        return CompletableFuture.supplyAsync(() -> {
            try (in) {
                byte[] b = in.readNBytes(64 << 10);
                in.transferTo(java.io.OutputStream.nullOutputStream());
                return new String(b, StandardCharsets.UTF_8);
            } catch (IOException e) {
                return "";
            }
        });
    }

    /** The helper ssh asks for the password: it prints the variable set on that ssh process only. */
    private static Path askpass() throws IOException {
        Path p = Jobs.data().resolve("askpass.sh");
        if (!Files.exists(p)) {
            Files.createDirectories(p.getParent());
            Files.writeString(p, "#!/bin/sh\nprintf '%s\\n' \"$HEAP_ANALYZER_SSH_PASS\"\n", StandardCharsets.US_ASCII);
            try { Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwx------")); } catch (UnsupportedOperationException ignored) { /* not posix */ }
        }
        return p;
    }

    private static String quote(String s) { return "'" + s.replace("'", "'\\''") + "'"; }

    /** A Turkish sentence for what ssh or scp wrote on stderr. */
    private static String explain(String err, Transfer t) {
        String e = err == null ? "" : err.trim();
        if (e.contains("Permission denied (") || e.contains("Too many authentication failures")) return "Kullanıcı adı ya da şifre yanlış (" + t.user + "@" + t.host + ").";
        if (e.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") || e.contains("Host key verification failed"))
            return "Sunucunun SSH anahtarı daha önce kaydedilenden farklı; aktarım güvenlik için durduruldu. Sunucu yeniden kurulduysa " + Jobs.data().resolve("known_hosts") + " dosyasından " + t.host + " satırını silin.";
        if (e.contains("Could not resolve hostname")) return "Sunucu adı çözülemedi: " + t.host + ".";
        if (e.contains("Connection refused")) return t.host + " sunucusu " + t.port + " portunda bağlantı kabul etmiyor.";
        if (e.contains("timed out") || e.contains("No route to host") || e.contains("Network is unreachable")) return t.host + " sunucusuna " + t.port + " portundan ulaşılamadı.";
        if (e.contains("No such file")) return "Dosya sunucuda bulunamadı: " + t.path + ".";
        if (e.contains("Permission denied")) return "Dosyayı okuma izni yok: " + t.path + ".";
        if (e.contains("No space left")) return "Bu sunucuda diskte yer kalmadı.";
        String last = e.isEmpty() ? "bilinmeyen hata" : e.lines().reduce((a, b) -> b).orElse(e);
        return "Aktarım başarısız: " + (last.length() > 300 ? last.substring(0, 300) + "…" : last);
    }
}
