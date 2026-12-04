package io.heapanalyzer;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Uploads from the browser, in chunks, into the inbox. A file being uploaded is {@code <name>.<size>.upload} until its last chunk is in,
 * then it is renamed to {@code <name>}; choosing the same file again resumes from the bytes already on disk.
 */
final class Uploads {
    private Uploads() {}

    static final long CHUNK = 32L << 20;
    static final long CHUNK_MAX = 64L << 20;
    private static final Pattern PART = Pattern.compile("(.+\\.hprof)\\.([0-9]{1,15})\\.upload");
    private static final Map<String, Object> LOCKS = new ConcurrentHashMap<>();

    /** A refusal: the HTTP status, the message and, for a chunk at the wrong offset, the offset to resume from. */
    static final class Bad extends Exception {
        final int status;
        final long offset;
        Bad(int status, String message) { this(status, message, -1); }
        Bad(int status, String message, long offset) { super(message, null, false, false); this.status = status; this.offset = offset; }
    }

    record Partial(String name, long size, long done, long modified) {}

    /** The file name the upload is kept under in the inbox, ending in .hprof; null when nothing usable is left. */
    static String clean(String raw) {
        if (raw == null) return null;
        String n = raw.replace('\\', '/');
        n = n.substring(n.lastIndexOf('/') + 1).trim();
        n = n.replaceAll("[^A-Za-z0-9._-]", "_").replaceAll("^[.]+", "");
        if (!n.toLowerCase(Locale.ROOT).endsWith(".hprof")) n += ".hprof";
        if (n.length() > 120) n = n.substring(n.length() - 120);
        return n.equalsIgnoreCase(".hprof") ? null : n;
    }

    private static Path part(String name, long size) { return Jobs.inbox().resolve(name + "." + size + ".upload"); }

    static long free() {
        try {
            Path in = Jobs.inbox();
            Files.createDirectories(in);
            return Files.getFileStore(in).getUsableSpace();
        } catch (IOException e) {
            return -1;
        }
    }

    static List<Partial> partials() throws IOException {
        List<Partial> out = new ArrayList<>();
        Path in = Jobs.inbox();
        if (!Files.isDirectory(in)) return out;
        try (Stream<Path> s = Files.list(in)) {
            for (Path p : (Iterable<Path>) s::iterator) {
                Matcher m = PART.matcher(p.getFileName().toString());
                if (!m.matches() || !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) continue;
                out.add(new Partial(m.group(1), Long.parseLong(m.group(2)), Files.size(p), Files.getLastModifiedTime(p).toMillis()));
            }
        }
        out.sort(Comparator.comparingLong(Partial::modified).reversed());
        return out;
    }

    /** Where an upload of this file stands: the name it gets, the bytes already in, and the free space. */
    static Map<String, Object> status(String raw, long size) throws Bad, IOException {
        String name = clean(raw);
        if (name == null) throw new Bad(400, "Dosya adı geçersiz.");
        if (size <= 0) throw new Bad(400, "Dosya boş.");
        if (Files.exists(Jobs.inbox().resolve(name), LinkOption.NOFOLLOW_LINKS))
            throw new Bad(409, "Gelen kutusunda " + name + " adında bir dosya zaten var. Önce onu silin ya da dosyanın adını değiştirin.");
        Path p = part(name, size);
        long done = Files.exists(p) ? Files.size(p) : 0;
        if (done > size) { Files.delete(p); done = 0; }
        long free = free();
        if (free >= 0 && size - done > free)
            throw new Bad(507, "Diskte yer yok: " + Fmt.bytes(size - done) + " gerekli, " + Fmt.bytes(free) + " boş.");
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("offset", done);
        m.put("free", free);
        m.put("chunk", CHUNK);
        return m;
    }

    /** Writes one chunk at offset; returns the bytes on disk afterwards. */
    static long chunk(String name, long size, long offset, long length, InputStream in) throws Bad, IOException {
        if (name == null || !name.equals(clean(name))) throw new Bad(400, "Dosya adı geçersiz.");
        if (size <= 0 || offset < 0 || length <= 0 || length > CHUNK_MAX || offset + length > size) throw new Bad(400, "Parça sınırların dışında.");
        Path p = part(name, size);
        Files.createDirectories(p.getParent());
        synchronized (LOCKS.computeIfAbsent(p.toString(), k -> new Object())) {
            try (FileChannel ch = FileChannel.open(p, StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
                long cur = ch.size();
                if (cur != offset) throw new Bad(409, "Parça beklenen yerde değil.", cur);
                ch.position(offset);
                byte[] buf = new byte[1 << 20];
                long n = 0;
                for (int r; (r = in.read(buf)) > 0; ) {
                    n += r;
                    if (n > length) { ch.truncate(offset); throw new Bad(400, "Parça bildirilenden büyük."); }
                    ByteBuffer bb = ByteBuffer.wrap(buf, 0, r);
                    while (bb.hasRemaining()) ch.write(bb);
                }
                if (offset == 0 && n >= 18) {
                    String why = header(ch);
                    if (why != null) { ch.close(); Files.deleteIfExists(p); throw new Bad(415, why); }
                }
                return offset + n;
            }
        }
    }

    /** null for an uncompressed hprof file, otherwise why it cannot be analysed. */
    static String header(Path p) throws IOException {
        try (FileChannel ch = FileChannel.open(p, StandardOpenOption.READ)) { return ch.size() < 18 ? "Dosya hprof olamayacak kadar küçük." : header(ch); }
    }

    /** null for an uncompressed hprof, otherwise why the file cannot be analysed. */
    private static String header(FileChannel ch) throws IOException {
        ByteBuffer b = ByteBuffer.allocate(18);
        ch.read(b, 0);
        byte[] h = b.array();
        if ((h[0] & 0xff) == 0x1f && (h[1] & 0xff) == 0x8b) return "Dosya gzip ile sıkıştırılmış. Önce açın (gunzip), sonra .hprof dosyasını yükleyin.";
        if (h[0] == 'P' && h[1] == 'K') return "Dosya zip arşivi. İçindeki .hprof dosyasını çıkarıp yükleyin.";
        if (!new String(h, 0, 17, StandardCharsets.ISO_8859_1).equals("JAVA PROFILE 1.0.")) return "Bu bir hprof dosyası değil (JAVA PROFILE başlığı yok).";
        return null;
    }

    /** Renames the finished upload into the inbox. */
    static Path done(String name, long size) throws Bad, IOException {
        if (name == null || !name.equals(clean(name)) || size <= 0) throw new Bad(400, "Dosya adı geçersiz.");
        Path p = part(name, size), target = Jobs.inbox().resolve(name);
        synchronized (LOCKS.computeIfAbsent(p.toString(), k -> new Object())) {
            if (!Files.exists(p)) throw new Bad(404, "Yükleme bulunamadı.");
            long have = Files.size(p);
            if (have != size) throw new Bad(409, "Dosyanın tamamı gelmedi.", have);
            try {
                Files.move(p, target);
            } catch (FileAlreadyExistsException e) {
                throw new Bad(409, "Gelen kutusunda " + name + " adında bir dosya zaten var.");
            }
        }
        LOCKS.remove(p.toString());
        return target;
    }

    static void cancel(String name, long size) throws IOException {
        if (name == null || !name.equals(clean(name)) || size <= 0) return;
        Path p = part(name, size);
        synchronized (LOCKS.computeIfAbsent(p.toString(), k -> new Object())) { Files.deleteIfExists(p); }
        LOCKS.remove(p.toString());
    }
}
