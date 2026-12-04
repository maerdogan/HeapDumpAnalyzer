package io.heapanalyzer;

import io.heapanalyzer.Hprof.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static io.heapanalyzer.Hprof.*;

/**
 * Reads an hprof file without building an index of it. The first pass keeps only what is small: names, classes, roots, thread stacks,
 * the class histogram, the largest objects and a few sample instances of each class. Every later pass reads the whole heap again, but only
 * looks for the objects that refer to a small set of targets, and reads a small set of objects in full. The heap dump segments are read
 * by several threads at once.
 */
final class Engine implements AutoCloseable {
    static final int TOP_K = 64, SAMPLES = 16, SMALL_ARRAY = 64, ARRAY_SAMPLE = 1000, RAW_MAX = 4096, PRIM_MAX = 8192;
    static final long GROUP_BYTES = 64L << 20;
    static final int BUF = 4 << 20;

    interface Progress { void at(String phase, int pass, long done, long total); }

    record Top(long id, long size, long key, long offset, int kind) {}

    final Path file;
    final int threads;
    final Progress progress;
    final FileChannel ch;
    final long fileSize;
    int idSize;
    long dumpTime;
    long start; // first record

    final LongMap<String> utf8 = new LongMap<>(1 << 16);
    final LongMap<String> classNames = new LongMap<>(1 << 14);
    final Map<Integer, Long> classBySerial = new HashMap<>();
    final LongMap<Frame> frames = new LongMap<>(1 << 12);
    final Map<Integer, Trace> traces = new HashMap<>();
    final List<long[]> groups = new ArrayList<>(); // {offset, length} of runs of heap dump segments
    long heapBytesInFile;

    final LongMap<ClassInfo> classes = new LongMap<>(1 << 14);
    final LongMap<Root> roots = new LongMap<>(1 << 14);
    final Map<Integer, long[]> threadObjs = new TreeMap<>(); // thread serial -> {thread object id, stack trace serial}
    final LongMap<StaticRef> statics = new LongMap<>(1 << 14); // referenced object -> class and static field
    final LongMap<long[]> hist = new LongMap<>(1 << 14); // class id, or -type for primitive arrays -> {count, bytes, samples...}
    final List<Top> top = new ArrayList<>();
    long objects, heapBytes;
    int passes;
    final List<Double> passSeconds = new ArrayList<>();

    Engine(Path file, int threads, Progress progress) throws IOException {
        this.file = file;
        this.threads = Math.max(1, threads);
        this.progress = progress;
        this.ch = FileChannel.open(file, StandardOpenOption.READ);
        this.fileSize = ch.size();
    }

    @Override public void close() throws IOException { ch.close(); }

    String name(long classKey) {
        if (classKey < 0) return primName((int) -classKey);
        String n = classNames.get(classKey);
        return n != null ? n : "class@" + Long.toHexString(classKey);
    }

    String utf(long id) { String s = utf8.get(id); return s != null ? s : "?"; }

    // ---------------------------------------------------------------- first pass

    void firstPass() throws IOException, InterruptedException {
        long t0 = System.nanoTime();
        header();
        topLevel();
        System.out.printf("structure: %d heap dump segments in %d groups, %.1f s%n", work.stream().mapToInt(List::size).sum(), work.size(), (System.nanoTime() - t0) / 1e9);
        List<P1> ws = parallel(P1::new, "Sınıf ve nesne özeti", 1);
        for (P1 w : ws) {
            objects += w.objects; heapBytes += w.bytes;
            for (long[] r : w.roots) {
                if (r[0] == 0) continue;
                Root nr = new Root((int) r[1], (int) r[2], (int) r[3]);
                Root old = roots.get(r[0]);
                if (old == null || (!old.ofThread() && nr.ofThread())) roots.put(r[0], nr);
            }
            for (long[] t : w.threads) threadObjs.put((int) t[1], new long[]{t[0], t[2]});
            for (ClassInfo c : w.classes) if (c.id != 0) classes.put(c.id, c);
            for (long[] s : w.statics) if (s[0] != 0) statics.putIfAbsent(s[0], new StaticRef(s[1], s[2]));
            w.hist.forEach((k, v) -> {
                long[] m = hist.get(k);
                if (m == null) { hist.put(k, v); return; }
                long seenA = m[0], seenB = v[0];
                m[0] += v[0]; m[1] += v[1];
                // each sample set stands for the instances its worker saw: draw from them in that proportion
                List<Long> a = new ArrayList<>(), b = new ArrayList<>();
                for (int i = 0; i < SAMPLES; i++) { if (m[2 + i] != 0) a.add(m[2 + i]); if (v[2 + i] != 0) b.add(v[2 + i]); }
                Random rnd = new Random(seenA * 31 + seenB);
                Collections.shuffle(a, rnd); Collections.shuffle(b, rnd);
                for (int i = 0; i < SAMPLES; i++) {
                    boolean fromA = !a.isEmpty() && (b.isEmpty() || rnd.nextDouble() * (seenA + seenB) < seenA);
                    List<Long> src = fromA ? a : b;
                    m[2 + i] = src.isEmpty() ? 0 : src.remove(src.size() - 1);
                }
            });
            top.addAll(w.top);
        }
        top.sort((a, b) -> Long.compare(b.size, a.size));
        if (top.size() > TOP_K) top.subList(TOP_K, top.size()).clear();
        link();
        System.out.printf("first pass done: %d objects, %.1f s since start%n", objects, (System.nanoTime() - t0) / 1e9);
    }

    private void header() throws IOException {
        ByteBuffer b = ByteBuffer.allocate(64);
        ch.read(b, 0);
        int nul = -1;
        for (int i = 0; i < b.position(); i++) if (b.get(i) == 0) { nul = i; break; }
        String magic = nul > 0 ? new String(b.array(), 0, nul, StandardCharsets.US_ASCII) : "";
        if (!magic.startsWith("JAVA PROFILE 1.0")) throw new IOException("Bu dosya bir hprof heap dump değil (başlık: " + magic.replaceAll("[^ -~]", "?") + ")");
        idSize = b.getInt(nul + 1);
        if (idSize != 4 && idSize != 8) throw new IOException("Desteklenmeyen id boyutu: " + idSize);
        dumpTime = b.getLong(nul + 5);
        start = nul + 13;
    }

    private void topLevel() throws IOException {
        // a small buffer: between two record headers lies a whole heap dump segment, which this scan skips without reading
        In in = new In(ch, idSize, 64 << 10);
        in.seek(start);
        long lastReport = 0;
        while (in.pos + 9 <= fileSize) {
            if (in.pos - lastReport > (256L << 20)) { progress.at("Dosya yapısı okunuyor", 1, in.pos, fileSize); lastReport = in.pos; }
            int tag = in.u1();
            in.u4();
            long len = in.u4L();
            long body = in.pos;
            if (body + len > fileSize) len = fileSize - body; // a dump cut short: read what is there
            switch (tag) {
                case UTF8 -> {
                    long id = in.id();
                    byte[] s = new byte[(int) (len - idSize)];
                    in.read(s, 0, s.length);
                    if (id != 0) utf8.put(id, new String(s, StandardCharsets.UTF_8));
                }
                case LOAD_CLASS -> {
                    int serial = in.u4();
                    long cid = in.id();
                    in.u4();
                    String n = utf8.get(in.id());
                    // some JVMs write class records with id 0 (no class object): nothing in the heap can point to them
                    if (cid == 0) break;
                    classNames.put(cid, n == null ? "class@" + Long.toHexString(cid) : javaName(n));
                    classBySerial.put(serial, cid);
                }
                case FRAME -> {
                    long fid = in.id(), m = in.id(), sig = in.id(), src = in.id();
                    int cls = in.u4(), line = in.u4();
                    if (fid != 0) frames.put(fid, new Frame(m, sig, src, cls, line));
                }
                case TRACE -> {
                    int serial = in.u4(), thread = in.u4(), n = in.u4();
                    long[] f = new long[n];
                    for (int i = 0; i < n; i++) f[i] = in.id();
                    traces.put(serial, new Trace(thread, f));
                }
                case HEAP_DUMP, HEAP_DUMP_SEGMENT -> {
                    heapBytesInFile += len;
                    groups.add(new long[]{body, len});
                }
                default -> { }
            }
            in.seek(body + len);
        }
        mergeGroups();
    }

    /** Joins neighbouring segments into groups of about GROUP_BYTES, as a list of segment lists. */
    private final List<List<long[]>> work = new ArrayList<>();

    private void mergeGroups() {
        List<long[]> segs = new ArrayList<>(groups);
        groups.clear();
        List<long[]> cur = new ArrayList<>();
        long curLen = 0;
        for (long[] s : segs) {
            if (!cur.isEmpty() && curLen + s[1] > GROUP_BYTES) { work.add(cur); cur = new ArrayList<>(); curLen = 0; }
            cur.add(s); curLen += s[1];
        }
        if (!cur.isEmpty()) work.add(cur);
    }

    /** Lays out each class's instance fields: its own fields first, then its superclasses'. */
    private void link() {
        classes.forEach((id, c) -> {
            List<String> names = new ArrayList<>(), decl = new ArrayList<>();
            List<Byte> types = new ArrayList<>();
            ClassInfo k = c;
            for (int depth = 0; k != null && depth < 64; depth++) {
                String dn = name(k.id);
                for (int i = 0; i < k.fieldNames.length; i++) { names.add(utf(k.fieldNames[i])); types.add(k.fieldTypes[i]); decl.add(dn); }
                k = k.superId == 0 ? null : classes.get(k.superId);
            }
            int n = names.size();
            c.offsets = new int[n]; c.types = new byte[n]; c.names = names.toArray(new String[0]); c.declaring = decl.toArray(new String[0]);
            int off = 0, refs = 0;
            for (int i = 0; i < n; i++) {
                c.offsets[i] = off; c.types[i] = types.get(i);
                off += Hprof.size(c.types[i], idSize);
                if (c.types[i] == OBJECT) refs++;
            }
            c.refIdx = new int[refs];
            for (int i = 0, r = 0; i < n; i++) if (c.types[i] == OBJECT) c.refIdx[r++] = i;
        });
    }

    // ---------------------------------------------------------------- parallel reading

    abstract class Worker {
        final In in = new In(ch, idSize, BUF);
        int group;

        abstract void record(int tag, long at) throws IOException;

        void run(List<long[]> segs) throws IOException {
            for (long[] s : segs) {
                in.seek(s[0]);
                long end = s[0] + s[1];
                while (in.pos < end) {
                    long at = in.pos;
                    record(in.u1(), at);
                }
            }
        }

        /** Skips a root record; false when the tag is not a root. */
        boolean skipRoot(int tag) {
            int id = idSize;
            switch (tag) {
                case ROOT_UNKNOWN, ROOT_STICKY_CLASS, ROOT_MONITOR_USED -> in.skip(id);
                case ROOT_JNI_GLOBAL -> in.skip(2L * id);
                case ROOT_JNI_LOCAL, ROOT_JAVA_FRAME, ROOT_THREAD_OBJ -> in.skip(id + 8L);
                case ROOT_NATIVE_STACK, ROOT_THREAD_BLOCK -> in.skip(id + 4L);
                default -> { return false; }
            }
            return true;
        }

        /** Reads a CLASS_DUMP record; returns it when keep is set. */
        ClassInfo classDump(boolean keep, List<long[]> staticsOut) throws IOException {
            long cid = in.id();
            in.u4();
            long sup = in.id();
            in.skip(5L * idSize + 4);
            int cp = in.u2();
            for (int i = 0; i < cp; i++) { in.u2(); in.skip(Hprof.size(in.u1(), idSize)); }
            int ns = in.u2();
            for (int i = 0; i < ns; i++) {
                long nameId = in.id();
                int ty = in.u1();
                long v = in.value(ty);
                if (keep && ty == OBJECT && v != 0) staticsOut.add(new long[]{v, cid, nameId});
            }
            int nf = in.u2();
            long[] fn = keep ? new long[nf] : null;
            byte[] ft = keep ? new byte[nf] : null;
            for (int i = 0; i < nf; i++) {
                long nm = in.id();
                int ty = in.u1();
                if (keep) { fn[i] = nm; ft[i] = (byte) ty; }
            }
            if (!keep) return null;
            ClassInfo c = new ClassInfo();
            c.id = cid; c.superId = sup; c.fieldNames = fn; c.fieldTypes = ft;
            return c;
        }
    }

    private <W extends Worker> List<W> parallel(java.util.function.Supplier<W> make, String phase, int pass) throws IOException, InterruptedException {
        long total = 0;
        for (List<long[]> g : work) for (long[] s : g) total += s[1];
        final long all = total;
        AtomicInteger next = new AtomicInteger();
        AtomicLong done = new AtomicLong();
        long t0 = System.nanoTime();
        List<W> ws = new ArrayList<>();
        for (int i = 0; i < threads; i++) ws.add(make.get());
        ExecutorService pool = Executors.newFixedThreadPool(threads, r -> { Thread t = new Thread(r, "hprof-reader"); t.setDaemon(true); return t; });
        try {
            List<Future<?>> fs = new ArrayList<>();
            for (W w : ws) fs.add(pool.submit(() -> {
                int g;
                while ((g = next.getAndIncrement()) < work.size()) {
                    if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                    w.group = g;
                    List<long[]> segs = work.get(g);
                    w.run(segs);
                    long n = 0;
                    for (long[] s : segs) n += s[1];
                    progress.at(phase, pass, done.addAndGet(n), all);
                }
                return null;
            }));
            for (Future<?> f : fs) {
                try { f.get(); } catch (ExecutionException e) {
                    Throwable c = e.getCause();
                    if (c instanceof IOException io) throw io;
                    if (c instanceof InterruptedException ie) throw ie;
                    throw new IOException(c);
                }
            }
        } finally {
            pool.shutdownNow();
        }
        passes = Math.max(passes, pass);
        passSeconds.add(Math.round((System.nanoTime() - t0) / 1e8) / 10.0);
        return ws;
    }

    /** First pass: histogram, largest objects, samples, roots, threads, classes. */
    final class P1 extends Worker {
        final List<long[]> roots = new ArrayList<>(), threads = new ArrayList<>(), statics = new ArrayList<>();
        final List<ClassInfo> classes = new ArrayList<>();
        final LongMap<long[]> hist = new LongMap<>(1 << 12);
        final PriorityQueue<Top> top = new PriorityQueue<>(Comparator.comparingLong(Top::size));
        final Random rnd = new Random(42);
        long objects, bytes;

        @Override void record(int tag, long at) throws IOException {
            switch (tag) {
                case ROOT_UNKNOWN, ROOT_STICKY_CLASS, ROOT_MONITOR_USED -> roots.add(new long[]{in.id(), tag, 0, -1});
                case ROOT_JNI_GLOBAL -> { long id = in.id(); in.id(); roots.add(new long[]{id, tag, 0, -1}); }
                case ROOT_JNI_LOCAL, ROOT_JAVA_FRAME -> { long id = in.id(); int th = in.u4(), fr = in.u4(); roots.add(new long[]{id, tag, th, fr}); }
                case ROOT_NATIVE_STACK, ROOT_THREAD_BLOCK -> { long id = in.id(); roots.add(new long[]{id, tag, in.u4(), -1}); }
                case ROOT_THREAD_OBJ -> {
                    long id = in.id();
                    int serial = in.u4(), trace = in.u4();
                    roots.add(new long[]{id, tag, serial, -1});
                    threads.add(new long[]{id, serial, trace});
                }
                case CLASS_DUMP -> classes.add(classDump(true, statics));
                case INSTANCE_DUMP -> {
                    long id = in.id(); in.u4();
                    long cid = in.id(), n = in.u4L();
                    in.skip(n);
                    count(cid, id, instanceSize(idSize, n), at, INSTANCE);
                }
                case OBJ_ARRAY_DUMP -> {
                    long id = in.id(); in.u4();
                    long n = in.u4L(), acid = in.id();
                    in.skip(n * idSize);
                    count(acid, id, arraySize(idSize, n, idSize), at, OBJ_ARRAY);
                }
                case PRIM_ARRAY_DUMP -> {
                    long id = in.id(); in.u4();
                    long n = in.u4L();
                    int type = in.u1(), es = Hprof.size(type, idSize);
                    in.skip(n * es);
                    count(-type, id, arraySize(idSize, n, es), at, PRIM_ARRAY);
                }
                default -> throw new IOException("Bilinmeyen heap kaydı 0x" + Integer.toHexString(tag) + " (konum " + at + ")");
            }
        }

        private void count(long key, long id, long size, long at, int kind) {
            objects++; bytes += size;
            long[] e = hist.get(key);
            if (e == null) { e = new long[2 + SAMPLES]; hist.put(key, e); }
            long seen = ++e[0];
            e[1] += size;
            if (kind == INSTANCE) {
                if (seen <= SAMPLES) e[1 + (int) seen] = id;
                else { long r = (long) (rnd.nextDouble() * seen); if (r < SAMPLES) e[2 + (int) r] = id; }
            }
            if (top.size() < TOP_K) top.add(new Top(id, size, key, at, kind));
            else if (size > top.peek().size()) { top.poll(); top.add(new Top(id, size, key, at, kind)); }
        }
    }

    // ---------------------------------------------------------------- later passes

    static final class PassResult {
        final LongMap<Parent> parents = new LongMap<>();
        final LongMap<Obj> objs = new LongMap<>();
        LongMap.Longs linked; // for linked structures: object -> the object of the same class that refers to it; null when too large
    }

    /**
     * rank: 2 when the referrer is of another class than the object, which leads out of a linked structure rather than along it;
     * 1 for the next node of a hash map bucket, a short way to the map's table; 0 for another node of the same class;
     * -1 for an object already on the chain, taken only when nothing else refers to the object.
     */
    record Found(int group, Parent parent, int rank) {
        boolean better(Found o) { return o == null || rank > o.rank || (rank == o.rank && group < o.group); }
    }

    /** Class of each target of the coming pass, so a referrer of another class can be preferred. */
    LongMap<Long> targetClass = new LongMap<>();

    /** For each target of the coming pass, the objects already on its chain: a referrer among them would lead round in a circle. */
    LongMap<LongMap.Set> avoid = new LongMap<>();

    /** A node of a hash map bucket: its next field leads, within a few steps, to the map's table. */
    static boolean hashNode(String className) {
        return className.contains("Hash") && (className.endsWith("$Node") || className.endsWith("$Entry") || className.endsWith("$TreeNode") || className.endsWith("$HashEntry"));
    }

    private int rank(long target, Parent p) {
        LongMap.Set av = avoid.get(target);
        if (av != null && av.contains(p.id())) return -1;
        Long tc = targetClass.get(target);
        if (tc == null || tc != p.classId()) return 2;
        return "next".equals(p.field()) && hashNode(name(p.classId())) ? 1 : 0;
    }

    /**
     * Finds a parent for each target and reads each object of fetch in full. For each class in links (class -> field index), every
     * instance's reference in that field is collected, so a chain through a linked list can jump to the list's first node at once.
     */
    PassResult pass(LongMap.Set targets, LongMap.Set fetch, LongMap<Integer> links, long linkBudget, String phase) throws IOException, InterruptedException {
        int pass = passes + 1;
        AtomicLong linkCount = new AtomicLong();
        List<PN> ws = parallel(() -> new PN(targets, fetch, links, linkBudget, linkCount), phase, pass);
        PassResult r = new PassResult();
        LongMap<Found> best = new LongMap<>();
        for (PN w : ws) {
            w.found.forEach((k, f) -> { if (f.better(best.get(k))) best.put(k, f); });
            w.got.forEach(r.objs::put);
        }
        best.forEach((k, f) -> r.parents.put(k, f.parent()));
        if (links != null && links.size() > 0 && linkCount.get() <= linkBudget) {
            r.linked = new LongMap.Longs((int) linkCount.get());
            for (PN w : ws) for (int i = 0; i < w.pairCount; i += 2) r.linked.put(w.pairs[i], w.pairs[i + 1]);
        }
        for (PN w : ws) w.pairs = null;
        return r;
    }

    PassResult pass(LongMap.Set targets, LongMap.Set fetch, String phase) throws IOException, InterruptedException {
        return pass(targets, fetch, null, 0, phase);
    }

    /** Reads the objects of the given records directly, without a pass. */
    LongMap<Obj> readAt(List<Top> records) throws IOException {
        LongMap.Set want = new LongMap.Set();
        for (Top t : records) want.add(t.id());
        PN w = new PN(new LongMap.Set(), want);
        for (Top t : records) {
            w.in.seek(t.offset());
            w.record(w.in.u1(), t.offset());
        }
        return w.got;
    }

    final class PN extends Worker {
        final LongMap.Set targets, fetch;
        final boolean scan;
        final LongMap<Found> found = new LongMap<>();
        final LongMap<Obj> got = new LongMap<>();
        final LongMap<Integer> links;
        final long linkBudget;
        final AtomicLong linkCount;
        long[] pairs = new long[0];
        int pairCount;
        byte[] tmp = new byte[4096];

        PN(LongMap.Set targets, LongMap.Set fetch) { this(targets, fetch, null, 0, new AtomicLong()); }

        PN(LongMap.Set targets, LongMap.Set fetch, LongMap<Integer> links, long linkBudget, AtomicLong linkCount) {
            this.targets = targets; this.fetch = fetch; this.scan = !targets.isEmpty();
            this.links = links != null && links.size() > 0 ? links : null; this.linkBudget = linkBudget; this.linkCount = linkCount;
        }

        private void hit(long target, Parent p) {
            Found old = found.get(target);
            if (old != null && old.rank() == 2) return;
            Found f = new Found(group, p, rank(target, p));
            if (f.better(old)) found.put(target, f);
        }

        private void pair(long child, long parent) {
            if (linkCount.incrementAndGet() > linkBudget) { pairs = new long[0]; pairCount = 0; return; }
            if (pairCount + 2 > pairs.length) pairs = Arrays.copyOf(pairs, Math.max(1024, pairs.length * 2));
            pairs[pairCount++] = child; pairs[pairCount++] = parent;
        }

        @Override void record(int tag, long at) throws IOException {
            if (skipRoot(tag)) return;
            switch (tag) {
                case CLASS_DUMP -> classDump(false, null);
                case INSTANCE_DUMP -> instance();
                case OBJ_ARRAY_DUMP -> objArray();
                case PRIM_ARRAY_DUMP -> primArray();
                default -> throw new IOException("Bilinmeyen heap kaydı 0x" + Integer.toHexString(tag) + " (konum " + at + ")");
            }
        }

        private void instance() throws IOException {
            long id = in.id(); in.u4();
            long cid = in.id();
            int n = (int) in.u4L();
            boolean want = fetch.contains(id);
            Integer linkIdx = links == null ? null : links.get(cid);
            ClassInfo ci = scan || want || linkIdx != null ? classes.get(cid) : null;
            boolean refs = scan && ci != null && ci.refIdx != null && ci.refIdx.length > 0;
            if (!want && !refs && linkIdx == null) { in.skip(n); return; }
            if (tmp.length < n) tmp = new byte[Math.max(n, tmp.length * 2)];
            in.read(tmp, 0, n);
            if (linkIdx != null && ci != null && linkCount.get() <= linkBudget) {
                int off = ci.offsets[linkIdx];
                if (off + idSize <= n) { long v = id(tmp, off); if (v != 0) pair(v, id); }
            }
            if (refs) {
                for (int idx : ci.refIdx) {
                    int off = ci.offsets[idx];
                    if (off + idSize > n) break;
                    long v = id(tmp, off);
                    if (v != 0 && targets.contains(v)) hit(v, new Parent(id, cid, ci.names[idx], -1));
                }
            }
            if (want) {
                Obj o = new Obj();
                o.id = id; o.classId = cid; o.kind = INSTANCE; o.size = instanceSize(idSize, n); o.length = n;
                o.raw = Arrays.copyOf(tmp, Math.min(n, RAW_MAX));
                got.put(id, o);
            }
        }

        private void objArray() throws IOException {
            long id = in.id(); in.u4();
            long n = in.u4L(), acid = in.id();
            boolean want = fetch.contains(id);
            if (!want && !scan) { in.skip(n * idSize); return; }
            Obj o = null;
            long step = 1;
            long[] el = null;
            int cnt = 0;
            if (want) {
                o = new Obj();
                o.id = id; o.classId = acid; o.kind = OBJ_ARRAY; o.size = arraySize(idSize, n, idSize); o.length = n;
                o.allElems = n <= SMALL_ARRAY;
                step = o.allElems ? 1 : Math.max(1, n / ARRAY_SAMPLE);
                el = new long[(int) Math.min(n, o.allElems ? SMALL_ARRAY : ARRAY_SAMPLE + 1)];
            }
            for (long i = 0; i < n; i++) {
                long v = in.id();
                if (v == 0) continue;
                if (scan && targets.contains(v)) hit(v, new Parent(id, acid, null, i));
                if (o != null) {
                    o.nonNull++;
                    if (i % step == 0 && cnt < el.length) el[cnt++] = v;
                }
            }
            if (o != null) { o.elems = Arrays.copyOf(el, cnt); got.put(id, o); }
        }

        private void primArray() throws IOException {
            long id = in.id(); in.u4();
            long n = in.u4L();
            int type = in.u1(), es = Hprof.size(type, idSize);
            long bytes = n * es;
            if (!fetch.contains(id)) { in.skip(bytes); return; }
            Obj o = new Obj();
            o.id = id; o.classId = -type; o.kind = PRIM_ARRAY; o.primType = type; o.size = arraySize(idSize, n, es); o.length = n;
            int keep = (int) Math.min(bytes, PRIM_MAX);
            o.raw = new byte[keep];
            in.read(o.raw, 0, keep);
            in.skip(bytes - keep);
            got.put(id, o);
        }

        private long id(byte[] b, int off) {
            if (idSize == 8) return ((long) (b[off] & 0xff) << 56) | ((long) (b[off + 1] & 0xff) << 48) | ((long) (b[off + 2] & 0xff) << 40) | ((long) (b[off + 3] & 0xff) << 32)
                    | ((long) (b[off + 4] & 0xff) << 24) | ((b[off + 5] & 0xff) << 16) | ((b[off + 6] & 0xff) << 8) | (b[off + 7] & 0xff);
            return ((long) (b[off] & 0xff) << 24) | ((b[off + 1] & 0xff) << 16) | ((b[off + 2] & 0xff) << 8) | (b[off + 3] & 0xff);
        }
    }

    // ---------------------------------------------------------------- field access on fetched instances

    /** Value of an instance field from the raw bytes: ids for objects, the bits for primitives. 0 when missing. */
    long field(Obj o, int idx) {
        ClassInfo c = classes.get(o.classId);
        if (c == null || idx < 0 || o.raw == null) return 0;
        int off = c.offsets[idx], sz = Hprof.size(c.types[idx], idSize);
        if (off + sz > o.raw.length) return 0;
        long v = 0;
        for (int i = 0; i < sz; i++) v = (v << 8) | (o.raw[off + i] & 0xff);
        return v;
    }

    long field(Obj o, String name) {
        ClassInfo c = classes.get(o.classId);
        return c == null ? 0 : field(o, c.field(name, null));
    }

    /** Non-null object references of a fetched object, with the field name (or null for array elements). */
    List<Map.Entry<String, Long>> refs(Obj o) {
        List<Map.Entry<String, Long>> out = new ArrayList<>();
        if (o.kind == INSTANCE) {
            ClassInfo c = classes.get(o.classId);
            if (c == null || c.refIdx == null) return out;
            for (int idx : c.refIdx) { long v = field(o, idx); if (v != 0) out.add(Map.entry(c.names[idx], v)); }
        } else if (o.kind == OBJ_ARRAY && o.elems != null) {
            for (long v : o.elems) out.add(new AbstractMap.SimpleEntry<>(null, v));
        }
        return out;
    }
}
