package io.heapanalyzer;

import io.heapanalyzer.Hprof.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.function.Consumer;
import java.util.regex.Pattern;

import static io.heapanalyzer.Hprof.*;

/**
 * Who holds the memory: the largest objects and a few sample instances of the largest classes are followed back to a GC root, one pass
 * per step. A thread root names the thread; its stack, the Spring Batch step and job and the SQL it holds are read from the objects near
 * its stack. What each large object keeps alive is estimated from samples of what it refers to, four levels deep.
 */
final class Analysis {
    static final long BIG = 1L << 20;
    static final int MIN_TOP = 10, TOP_CLASSES = 5, MAX_CHAIN = 32;
    static final double MIN_SHARE = 0.005;
    static final int SAMPLE_PASSES = 10;

    final Engine e;
    final boolean mask;
    final int maxPasses;
    final Consumer<Map<String, Object>> partial;
    final long started = System.currentTimeMillis();

    Analysis(Engine e, boolean mask, int maxPasses, Consumer<Map<String, Object>> partial) {
        this.e = e; this.mask = mask; this.maxPasses = maxPasses; this.partial = partial;
    }

    static final class Link { long id, classKey; String via; }

    static final class Target {
        long id, classKey, shallow;
        int kind;
        boolean sample;
        double estimate;
        final List<Link> links = new ArrayList<>();
        final LongMap.Set path = new LongMap.Set();
        long head;
        boolean done;
        String holder, root, end;
        long linkClass; // set while the chain runs through a linked structure of this class, to jump to its first node
        String linkField;
        boolean jumped;

        /** Class of the object at the head of the chain. */
        long headClass() { return links.isEmpty() ? classKey : links.get(links.size() - 1).classKey; }
    }

    final Map<Long, Target> targets = new LinkedHashMap<>();
    /** The passes stopped because the open chains together held too little to read the file again. */
    boolean small;
    final Map<Long, Integer> samplesOf = new HashMap<>();
    Estimator est;
    Explorer ex;
    /** Element counts of collections met by the explorer or on chains: collection id -> size. */
    final LongMap<Long> collSize = new LongMap<>();
    /** Collections on chains whose size is still to be read. */
    LongMap.Set wantColl = new LongMap.Set();

    Map<String, Object> run() throws IOException, InterruptedException {
        e.firstPass();
        partial.accept(report(true));
        select();
        long t1 = System.nanoTime();
        est = new Estimator();
        est.start();
        ex = new Explorer();
        ex.seed();
        System.out.printf("largest objects read and threads seeded in %.1f s%n", (System.nanoTime() - t1) / 1e9);
        for (int p = 0; p < maxPasses; p++) {
            LongMap.Set heads = new LongMap.Set();
            LongMap<Integer> links = new LongMap<>();
            double open = 0;
            for (Target t : targets.values()) {
                if (t.done || resolve(t)) continue;
                // after SAMPLE_PASSES, a sample of a class no longer earns a pass of its own: only the largest objects do
                if (!t.sample || p < SAMPLE_PASSES) open += value(t);
                if (t.linkClass != 0) {
                    ClassInfo ci = e.classes.get(t.linkClass);
                    int idx = ci == null ? -1 : ci.field(t.linkField, null);
                    if (idx >= 0) { links.put(t.linkClass, idx); continue; }
                    t.linkClass = 0;
                }
                heads.add(t.head);
            }
            LongMap.Set fetch = new LongMap.Set();
            est.next(fetch);
            int fromEst = fetch.size();
            ex.next(fetch);
            LongMap.Set colls = wantColl;
            wantColl = new LongMap.Set();
            colls.forEach(id -> { if (!collSize.containsKey(id)) fetch.add(id); });
            System.out.printf("pass %d: %d chains open, %d linked structures, %d objects to read (%d for estimates, %d for threads)%n",
                    e.passes + 1, heads.size(), links.size(), fetch.size(), fromEst, fetch.size() - fromEst);
            // chains that together hold almost nothing ride along with other work, but get no pass of their own
            if (open < e.heapBytes * MIN_SHARE && fetch.isEmpty()) { small = true; break; }
            long budget = Runtime.getRuntime().maxMemory() / 96;
            LongMap<Long> tc = new LongMap<>();
            LongMap<LongMap.Set> avoid = new LongMap<>();
            for (Target t : targets.values()) {
                if (t.done || !heads.contains(t.head)) continue;
                tc.put(t.head, t.headClass());
                LongMap.Set on = avoid.get(t.head);
                if (on == null) avoid.put(t.head, on = new LongMap.Set());
                t.path.forEach(on::add);
            }
            e.targetClass = tc;
            e.avoid = avoid;
            Engine.PassResult r = e.pass(heads, fetch, links, budget, heads.isEmpty() && links.size() == 0 ? "İş, thread ve SQL bilgisi" : "Belleği tutan zincirler");
            for (Target t : targets.values()) {
                if (t.done || t.linkClass == 0) continue;
                jump(t, r.linked);
            }
            for (Target t : targets.values()) {
                if (t.done || !heads.contains(t.head)) continue;
                Parent par = r.parents.get(t.head);
                if (par == null) { t.done = true; t.holder = "none"; t.end = "Bu nesneye başka hiçbir nesne referans vermiyor (erişilemez, GC bekliyor olabilir)."; continue; }
                Link l = new Link();
                l.id = par.id();
                l.classKey = par.classId();
                l.via = par.field() != null ? par.field() : "[" + par.index() + "]";
                t.links.add(l);
                if (!t.path.add(par.id())) { t.done = true; t.holder = "cycle"; t.end = "Bu nesneye yalnızca zincirdeki nesneler referans veriyor: köke bağlı olmayan bir döngü (GC bekliyor olabilir)."; continue; }
                t.head = par.id();
                if (t.links.size() >= MAX_CHAIN) { t.done = true; t.holder = "long"; t.end = "Zincir " + MAX_CHAIN + " halkadan uzun (bağlı liste gibi bir yapı)."; continue; }
                // two steps in a row through the same field to an object of its own class: a linked list, a queue, a chain of nodes.
                // A hash map bucket is not one: it is a few nodes long and its first node sits in the map's table.
                int n = t.links.size();
                if (!t.jumped && n >= 2 && par.field() != null) {
                    Link a = t.links.get(n - 1), b = t.links.get(n - 2);
                    long before = n >= 3 ? t.links.get(n - 3).classKey : t.classKey;
                    boolean bucket = "next".equals(a.via) && Engine.hashNode(e.name(a.classKey));
                    if (a.classKey == b.classKey && b.classKey == before && a.via.equals(b.via) && !bucket) { t.linkClass = a.classKey; t.linkField = a.via; }
                }
            }
            est.apply(r.objs);
            ex.apply(r.objs);
            colls.forEach(id -> { Obj o = r.objs.get(id); if (o != null) { long n = collectionSize(o); if (n >= 0) collSize.put(id, n); } });
            for (Target t : targets.values())
                for (Link l : t.links) if (l.id != 0 && isCollection(l.classKey) && !collSize.containsKey(l.id)) wantColl.add(l.id);
        }
        String why = small ? "Zincir yarıda bırakıldı: açık kalan zincirler ya sınıf örneği ya da birlikte heap'in %" + String.format(Locale.ROOT, "%.1f", MIN_SHARE * 100).replace('.', ',')
                + "'inden azını tutuyor, dosyayı yeniden okumaya değmedi."
                : "Geçiş sınırına (" + maxPasses + ") ulaşıldı, köke varılamadı. Daha uzun zincirler için --passes artırılabilir.";
        for (Target t : targets.values()) if (!t.done && !resolve(t)) { t.done = true; t.holder = "unresolved"; t.end = why; }
        est.finish();
        return report(false);
    }

    /** The largest objects, plus sample instances of the classes that take the most memory. */
    private void select() {
        int i = 0;
        for (Engine.Top t : e.top) {
            if (i >= MIN_TOP && t.size() < BIG) break;
            Target x = new Target();
            x.id = t.id(); x.classKey = t.key(); x.shallow = t.size(); x.kind = t.kind();
            x.head = x.id; x.path.add(x.id);
            targets.put(x.id, x);
            i++;
        }
        List<Map.Entry<Long, long[]>> cls = new ArrayList<>();
        e.hist.forEach((k, v) -> { if (k > 0 && !e.name(k).endsWith("[]")) cls.add(Map.entry(k, v)); });
        cls.sort((a, b) -> Long.compare(b.getValue()[1], a.getValue()[1]));
        for (int c = 0; c < Math.min(TOP_CLASSES, cls.size()); c++) {
            long[] v = cls.get(c).getValue();
            int n = 0;
            for (int s = 0; s < Engine.SAMPLES; s++) {
                long id = v[2 + s];
                if (id == 0 || targets.containsKey(id)) continue;
                Target x = new Target();
                x.id = id; x.classKey = cls.get(c).getKey(); x.kind = INSTANCE; x.sample = true;
                x.shallow = v[1] / Math.max(1, v[0]);
                x.head = id; x.path.add(id);
                targets.put(id, x);
                n++;
            }
            samplesOf.put(cls.get(c).getKey(), n);
        }
    }

    /** Follows the linked structure back to its first node in memory, then the chain goes on from there with ordinary passes. */
    private void jump(Target t, LongMap.Longs linked) {
        String field = t.linkField;
        long cls = t.linkClass;
        t.linkClass = 0; t.linkField = null; t.jumped = true;
        // too many links of this class to keep in memory: the chain goes on one step per pass instead
        if (linked == null) return;
        long h = t.head;
        long hops = 0;
        while (true) {
            long p = linked.get(h);
            if (p == 0) break;
            if (++hops > linked.size()) { t.done = true; t.holder = "cycle"; t.end = "Bağlı yapı (" + e.name(cls) + "." + field + ") döngüsel; köke ulaşılamadı."; return; }
            h = p;
        }
        if (hops > 0) {
            Link l = new Link();
            l.classKey = cls;
            l.via = field + " × " + String.format(Locale.ROOT, "%,d", hops).replace(',', '.');
            t.links.add(l);
            t.path.add(h);
            t.head = h;
        }
    }

    /** The memory a target stands for: what it keeps alive, or its share of its class for a sample. */
    double value(Target t) {
        if (!t.sample) return Math.max(t.estimate, t.shallow);
        long[] h = e.hist.get(t.classKey);
        if (h == null) return 0;
        // the class's instances share its memory, each sample stands for count / samples of them, with what it refers to
        return h[0] / (double) Math.max(1, samplesOf.getOrDefault(t.classKey, 1)) * (h[1] / (double) Math.max(1, h[0]) + t.estimate);
    }

    /** True when the chain's head is a GC root or a static field, and records which. */
    private boolean resolve(Target t) {
        if (t.done) return true;
        long h = t.head;
        Root r = e.roots.get(h);
        if (r != null && r.ofThread()) {
            t.done = true;
            t.holder = "thread:" + r.thread();
            t.root = switch (r.type()) {
                case ROOT_JAVA_FRAME -> "Yerel değişken: " + frameAt(r.thread(), r.frame());
                case ROOT_JNI_LOCAL -> "JNI yerel referansı: " + frameAt(r.thread(), r.frame());
                case ROOT_THREAD_OBJ -> "Thread nesnesinin kendisi (alanları, ör. ThreadLocal)";
                case ROOT_THREAD_BLOCK -> "Thread bloğu";
                default -> "Native stack";
            };
            return true;
        }
        StaticRef s = e.statics.get(h);
        if (s != null) {
            t.done = true;
            String n = e.name(s.classId()) + "." + e.utf(s.nameId());
            t.holder = "static:" + n;
            t.root = "Statik alan: " + n;
            return true;
        }
        if (r != null) {
            t.done = true;
            t.holder = switch (r.type()) {
                case ROOT_JNI_GLOBAL -> "jni";
                case ROOT_STICKY_CLASS -> "class";
                case ROOT_MONITOR_USED -> "monitor";
                default -> "root";
            };
            t.root = switch (r.type()) {
                case ROOT_JNI_GLOBAL -> "JNI global referansı";
                case ROOT_STICKY_CLASS -> "Sistem sınıfı";
                case ROOT_MONITOR_USED -> "Kilit (monitor) olarak kullanılan nesne";
                default -> "Bilinmeyen kök";
            };
            return true;
        }
        return false;
    }

    /** com.acme.batch.InvoiceReader.readAll(InvoiceReader.java:88) -> InvoiceReader.readAll(InvoiceReader.java:88) */
    static String shortFrame(String f) {
        int p = f.indexOf('(');
        String head = p < 0 ? f : f.substring(0, p);
        int m = head.lastIndexOf('.'), c = m < 0 ? -1 : head.lastIndexOf('.', m - 1);
        return c < 0 ? f : f.substring(c + 1);
    }

    String frameAt(int thread, int frame) {
        long[] th = e.threadObjs.get(thread);
        Trace tr = th == null ? null : e.traces.get((int) th[1]);
        if (tr == null || frame < 0 || frame >= tr.frames().length) return "(stack bilgisi yok)";
        return frame(tr.frames()[frame]);
    }

    String frame(long fid) {
        Frame f = e.frames.get(fid);
        if (f == null) return "?";
        Long cid = e.classBySerial.get(f.classSerial());
        String where = switch (f.line()) {
            case -2 -> "compiled";
            case -3 -> "native";
            default -> f.line() > 0 ? e.utf(f.source()) + ":" + f.line() : e.utf(f.source());
        };
        return (cid == null ? "?" : e.name(cid)) + "." + e.utf(f.method()) + "(" + where + ")";
    }

    List<String> stack(int thread, int max) {
        long[] th = e.threadObjs.get(thread);
        Trace tr = th == null ? null : e.traces.get((int) th[1]);
        List<String> out = new ArrayList<>();
        if (tr != null) for (int i = 0; i < Math.min(max, tr.frames().length); i++) out.add(frame(tr.frames()[i]));
        return out;
    }

    // ---------------------------------------------------------------- what a large object keeps alive

    /** Weighted samples: each sampled object stands for weight real objects; shared objects are counted once and not followed. */
    final class Estimator {
        static final int LEVELS = 4;
        final int[] budget = {0, 1000, 3000, 6000, 10000};
        final class Est { Target t; final LongMap.Set seen = new LongMap.Set(); List<long[]> cand = new ArrayList<>(); int next; }
        record Node(Est est, double weight, int level) {}
        final List<Est> ests = new ArrayList<>();
        LongMap<List<Node>> pending = new LongMap<>();
        final LongMap.Set targetIds = new LongMap.Set();

        void start() throws IOException {
            for (Target t : targets.values()) targetIds.add(t.id);
            List<Engine.Top> read = new ArrayList<>();
            for (Engine.Top tp : e.top) {
                Target t = targets.get(tp.id());
                if (t == null) continue;
                t.estimate = t.shallow;
                if (tp.kind() != PRIM_ARRAY) read.add(tp);
            }
            LongMap<Obj> got = e.readAt(read);
            for (Engine.Top tp : read) {
                Obj o = got.get(tp.id());
                if (o == null) continue;
                Est x = new Est();
                x.t = targets.get(tp.id());
                x.seen.add(o.id);
                ests.add(x);
                expand(x, o, 1.0, 0);
                schedule(x, 1);
            }
            // a sample instance: what it refers to, except objects of the sampled classes, which their own samples count
            for (Target t : targets.values()) {
                if (!t.sample) continue;
                Est x = new Est();
                x.t = t;
                x.seen.add(t.id);
                ests.add(x);
                add(t.id, new Node(x, 0.0, 0));
            }
        }

        private void expand(Est x, Obj o, double w, int level) {
            if (level >= LEVELS) return;
            double factor = o.kind == OBJ_ARRAY && !o.allElems && o.elems.length > 0 ? (double) o.nonNull / o.elems.length : 1.0;
            for (Map.Entry<String, Long> r : e.refs(o)) {
                long v = r.getValue();
                if (v == 0 || e.classNames.containsKey(v) || targetIds.contains(v) || x.seen.contains(v)) continue;
                x.cand.add(new long[]{v, Double.doubleToRawLongBits(w * factor)});
            }
        }

        /** Turns the candidates of one level into nodes to read in the next pass. */
        private void schedule(Est x, int level) {
            List<long[]> c = x.cand;
            x.cand = new ArrayList<>();
            if (c.isEmpty()) return;
            Map<Long, Integer> times = new HashMap<>();
            for (long[] a : c) times.merge(a[0], 1, Integer::sum);
            List<long[]> single = new ArrayList<>();
            for (long[] a : c) {
                int n = times.get(a[0]);
                if (n > 1) { // referred to by several sampled objects: shared, counted once
                    if (x.seen.add(a[0])) add(a[0], new Node(x, 1.0, -1));
                } else single.add(a);
            }
            double scale = 1.0;
            int cap = budget[level];
            if (single.size() > cap) {
                Collections.shuffle(single, new Random(x.t.id));
                scale = (double) single.size() / cap;
                single = single.subList(0, cap);
            }
            for (long[] a : single) if (x.seen.add(a[0])) add(a[0], new Node(x, Double.longBitsToDouble(a[1]) * scale, level));
        }

        private void add(long id, Node n) {
            List<Node> l = pending.get(id);
            if (l == null) { l = new ArrayList<>(2); pending.put(id, l); }
            l.add(n);
        }

        void next(LongMap.Set fetch) { pending.forEach((id, l) -> fetch.add(id)); }

        void apply(LongMap<Obj> objs) {
            LongMap<List<Node>> now = pending;
            pending = new LongMap<>();
            Set<Est> touched = new LinkedHashSet<>();
            now.forEach((id, nodes) -> {
                Obj o = objs.get(id);
                if (o == null) return;
                for (Node n : nodes) {
                    Est x = n.est();
                    if (x.t.sample && n.level() != 0 && samplesOf.containsKey(o.classId)) continue;
                    x.t.estimate += n.weight() * o.size;
                    if (n.level() >= 0) {
                        expand(x, o, n.level() == 0 ? 1.0 : n.weight(), n.level());
                        x.next = Math.max(x.next, n.level() + 1);
                        touched.add(x);
                    }
                }
            });
            for (Est x : touched) if (!x.cand.isEmpty()) schedule(x, Math.min(LEVELS, x.next));
        }

        void finish() {
            for (Target t : targets.values()) if (!t.sample) t.estimate = Math.min(t.estimate, e.heapBytes);
        }
    }

    // ---------------------------------------------------------------- collections

    private final Map<Long, Boolean> isColl = new HashMap<>();

    /** A java.util collection with an element count of its own (ArrayList, HashMap, LinkedList, ConcurrentHashMap, Vector…). */
    boolean isCollection(long classKey) {
        return isColl.computeIfAbsent(classKey, k -> {
            String cn = e.name(k);
            ClassInfo ci = e.classes.get(k);
            if (ci == null || !cn.startsWith("java.util.") || cn.indexOf('$') >= 0) return false;
            for (String f : SIZE_FIELDS) if (ci.field(f, null) >= 0) return true;
            return false;
        });
    }

    static final String[] SIZE_FIELDS = {"size", "elementCount", "baseCount"};

    /** Element count of a collection read in full; -1 when the object is not one. */
    long collectionSize(Obj o) {
        if (o.kind != INSTANCE || !isCollection(o.classId)) return -1;
        ClassInfo ci = e.classes.get(o.classId);
        for (String f : SIZE_FIELDS) {
            int idx = ci.field(f, null);
            if (idx >= 0) return number(o, ci, idx);
        }
        return -1;
    }

    /** An int or long field as a number; -1 for other types. */
    long number(Obj o, ClassInfo ci, int idx) {
        if (idx < 0) return -1;
        long v = e.field(o, idx);
        return switch (ci.types[idx]) { case INT -> (int) v; case LONG -> v; case SHORT -> (short) v; default -> -1; };
    }

    long number(Obj o, String... names) {
        ClassInfo ci = e.classes.get(o.classId);
        if (ci == null) return -1;
        for (String n : names) { int idx = ci.field(n, null); if (idx >= 0) return number(o, ci, idx); }
        return -1;
    }

    // ---------------------------------------------------------------- what each thread holds near its stack

    static final Pattern SQL = Pattern.compile("(?is)^\\s*(\\{\\s*call|call|select|with|insert|update|delete|merge)\\b.*");
    static final Pattern SQL_BODY = Pattern.compile("(?is).*\\b(from|into|set|values|call|using)\\b.*");
    static final Pattern URL = Pattern.compile("(?i)^(https?|wss?)://[^\\s\"'<>]{3,2000}$");
    static final long BIG_TEXT = 256 << 10;

    /** An object near a thread that fetches data: a JDBC statement or result set, an ORM query or session, an HTTP response, a JSON tree. */
    static final class Src {
        final long id;
        final String kind, cls, where;
        final int depth;
        long parent;
        final Set<String> sql = new LinkedHashSet<>(), urls = new LinkedHashSet<>();
        long fetchSize = -1, rows = -1, entities = -1, bodyBytes;
        Src(long id, String kind, String cls, String where, int depth) { this.id = id; this.kind = kind; this.cls = cls; this.where = where; this.depth = depth; }
    }

    /** A collection near a thread with many elements. */
    record Coll(long id, String cls, long size, String where, long anchor) {}

    /** A large text near a thread: a JSON or XML document, a response body. */
    record Text(String kind, long bytes, String where, long anchor) {}

    static final class Facts {
        String name, step, job;
        final LinkedHashMap<String, String> sql = new LinkedHashMap<>();
        final Map<String, Integer> sqlCopies = new LinkedHashMap<>(), urlCopies = new LinkedHashMap<>();
        final Map<String, String> urlWhere = new LinkedHashMap<>();
        final Map<Long, Src> srcs = new LinkedHashMap<>();
        final List<Coll> colls = new ArrayList<>();
        final List<Text> texts = new ArrayList<>();
        Map<String, Long> batch;
        int explored;
    }

    static String sourceKind(String cn) {
        if (cn.startsWith("java.lang.") || cn.endsWith("[]")) return null;
        String s = cn.substring(cn.lastIndexOf('.') + 1), l = s.toLowerCase(Locale.ROOT);
        if (l.contains("metadata") || l.contains("creator") || l.contains("setter") || l.contains("extractor") || l.contains("callback")) return null;
        if (l.matches(".*resultset(impl|proxy|wrapper)?")) return "resultset";
        if (l.matches(".*statement(impl|proxy|wrapper|handle)?") && !s.equals("MappedStatement")) return "statement";
        if (l.endsWith("persistencecontext")) return "orm";
        if ((cn.contains("hibernate") || cn.contains("persistence") || cn.contains("jooq") || cn.contains("querydsl")) && l.matches(".*query(impl)?")) return "query";
        if (l.matches(".*(httpresponse(impl)?|clienthttpresponse|responseentity|httpurlconnection|httpclientresponse)") || cn.equals("okhttp3.Response")) return "http";
        if (cn.startsWith("com.fasterxml.jackson.databind.node.") && (s.equals("ArrayNode") || s.equals("ObjectNode"))) return "json";
        return null;
    }

    static final String[] FETCH_FIELDS = {"fetchSize", "defaultRowPrefetch", "rowPrefetch", "fetchRows", "rowsToFetch"};
    static final String[] BATCH_FIELDS = {"readCount", "writeCount", "commitCount", "filterCount", "rollbackCount", "readSkipCount", "processSkipCount", "writeSkipCount"};

    final class Explorer {
        static final int MAX_DEPTH = 4, BATCH_DEPTH = 5, PER_THREAD = 3000, TOTAL = 1_500_000, MAX_SEEDS = 400;
        final LongMap<int[]> owner = new LongMap<>(1 << 14); // id -> {thread serial, depth}
        final LongMap<String> ctx = new LongMap<>(1 << 14);
        final LongMap<Long> anchorOf = new LongMap<>(1 << 12); // id -> the data source object above it
        final LongMap<String> origin = new LongMap<>(1 << 14); // id -> the code that holds it: the frame of its local variable
        final Map<Integer, Facts> facts = new TreeMap<>();
        final LongMap<long[]> values = new LongMap<>(); // value array -> {string id, coder}
        final LongMap<String> tags = new LongMap<>();
        LongMap.Set want = new LongMap.Set(), wantValues = new LongMap.Set();
        LongMap.Set asked = new LongMap.Set(), askedValues = new LongMap.Set();
        final LongMap.Set threadObjIds = new LongMap.Set();
        int total;

        void seed() {
            e.threadObjs.forEach((serial, t) -> { facts.put(serial, new Facts()); threadObjIds.add(t[0]); add(t[0], serial, 0, "Thread", true, 0, "Thread nesnesi"); });
            Map<Integer, Integer> seeds = new HashMap<>();
            e.roots.forEach((id, r) -> {
                if (!r.ofThread() || r.type() == ROOT_THREAD_OBJ) return;
                int n = seeds.merge(r.thread(), 1, Integer::sum);
                if (n <= MAX_SEEDS) add(id, r.thread(), 0, "yerel değişken", false, 0, shortFrame(frameAt(r.thread(), r.frame())));
            });
        }

        private void add(long id, int serial, int depth, String where, boolean force, long anchor, String from) {
            if (id == 0 || owner.containsKey(id) || e.classNames.containsKey(id)) return;
            Facts f = facts.computeIfAbsent(serial, k -> new Facts());
            if (!force && (f.explored >= PER_THREAD || total >= TOTAL)) return;
            f.explored++; total++;
            owner.put(id, new int[]{serial, depth});
            ctx.put(id, where);
            if (anchor != 0) anchorOf.put(id, anchor);
            if (from != null) origin.put(id, from);
            want.add(id);
        }

        void next(LongMap.Set fetch) {
            asked = want; askedValues = wantValues;
            want = new LongMap.Set(); wantValues = new LongMap.Set();
            values.forEach((id, v) -> { if (askedValues.contains(id)) fetch.add(id); });
            owner.forEach((id, o) -> { if (asked.contains(id)) fetch.add(id); });
        }

        void apply(LongMap<Obj> objs) {
            values.forEach((vid, req) -> {
                if (!askedValues.contains(vid)) return;
                Obj a = objs.get(vid);
                if (a == null || a.raw == null) return;
                String text = decode(a, (int) req[1]);
                long sid = req[0];
                int[] own = owner.get(sid);
                if (own == null) return;
                Facts f = facts.get(own[0]);
                String tag = tags.get(sid);
                if ("name".equals(tag) && f.name == null) f.name = text;
                else if ("step".equals(tag) && f.step == null) f.step = text;
                else if ("job".equals(tag) && f.job == null) f.job = text;
                Long anc = anchorOf.get(sid);
                Src src = anc == null ? null : f.srcs.get(anc);
                String where = at(sid);
                String t = text.strip();
                if (t.length() >= 16 && SQL.matcher(t).matches() && SQL_BODY.matcher(t).matches()) {
                    String q = mask ? Mask.sql(t) : t;
                    if (f.sql.size() < 8) f.sql.putIfAbsent(q, where);
                    f.sqlCopies.merge(q, 1, Integer::sum);
                    if (src != null) src.sql.add(q);
                } else if (URL.matcher(t).matches()) {
                    String u = Mask.url(t, mask);
                    f.urlCopies.merge(u, 1, Integer::sum);
                    f.urlWhere.putIfAbsent(u, where);
                    if (src != null) src.urls.add(u);
                }
                if (a.size >= BIG_TEXT) {
                    char c = t.isEmpty() ? ' ' : t.charAt(0);
                    String kind = c == '{' || c == '[' ? "JSON" : c == '<' ? "XML" : "Metin";
                    if (f.texts.size() < 20) f.texts.add(new Text(kind, a.size, where, anc == null ? 0 : anc));
                    if (src != null) src.bodyBytes += a.size;
                }
            });
            owner.forEach((id, own) -> {
                if (!asked.contains(id)) return;
                Obj o = objs.get(id);
                if (o != null) visit(o, own[0], own[1]);
            });
        }

        private void visit(Obj o, int serial, int depth) {
            String cn = e.name(o.classId);
            String simple = cn.substring(cn.lastIndexOf('.') + 1);
            Long a0 = anchorOf.get(o.id);
            long anchor = a0 == null ? 0 : a0;
            Facts f = facts.get(serial);
            if (o.kind == INSTANCE && cn.equals("java.lang.String")) {
                long v = e.field(o, "value");
                ClassInfo ci = e.classes.get(o.classId);
                int coder = ci != null && ci.field("coder", null) >= 0 ? (int) e.field(o, "coder") : -1;
                if (v != 0) { values.put(v, new long[]{o.id, coder}); wantValues.add(v); }
                return;
            }
            int max = cn.startsWith("org.springframework.batch") ? BATCH_DEPTH : MAX_DEPTH;
            if (o.kind == INSTANCE) {
                ClassInfo ci = e.classes.get(o.classId);
                if (ci == null) return;
                long size = collectionSize(o);
                if (size >= 0) {
                    collSize.put(o.id, size);
                    Src s = anchor == 0 ? null : f.srcs.get(anchor);
                    if (s != null && depth <= s.depth + 2) {
                        String w = ctx.get(o.id);
                        if (w != null && (w.contains("entitiesByKey") || w.contains("entityEntr"))) s.entities = Math.max(s.entities, size);
                        else s.rows = Math.max(s.rows, size);
                    }
                    if (size >= 1000 && f.colls.size() < 50) f.colls.add(new Coll(o.id, cn, size, at(o.id), anchor));
                }
                String kind = sourceKind(cn);
                if (kind != null && f.srcs.size() < 500) {
                    Src s = new Src(o.id, kind, cn, at(o.id), depth);
                    s.parent = anchor;
                    s.fetchSize = number(o, FETCH_FIELDS);
                    f.srcs.put(o.id, s);
                    anchor = o.id;
                }
                if (threadObjIds.contains(o.id)) tag(o, ci.field("name", "java.lang.Thread"), "name", serial, depth, simple, anchor);
                if (simple.endsWith("StepExecution")) {
                    tag(o, ci.field("stepName", null), "step", serial, depth, simple, anchor);
                    if (f.batch == null) {
                        Map<String, Long> b = new LinkedHashMap<>();
                        for (String n : BATCH_FIELDS) { long v = number(o, n); if (v >= 0) b.put(n, v); }
                        if (!b.isEmpty()) f.batch = b;
                    }
                }
                if (simple.endsWith("JobInstance")) tag(o, ci.field("jobName", null), "job", serial, depth, simple, anchor);
                if (depth + 1 > max) return;
                String from = origin.get(o.id);
                for (Map.Entry<String, Long> r : e.refs(o)) add(r.getValue(), serial, depth + 1, simple + "." + r.getKey(), false, anchor, from);
            } else if (o.kind == OBJ_ARRAY && o.allElems && depth + 1 <= max) {
                String from = origin.get(o.id), w = ctx.get(o.id);
                for (long v : o.elems) add(v, serial, depth + 1, w == null ? simple : w + "[]", false, anchor, from);
            }
        }

        private void tag(Obj o, int idx, String tag, int serial, int depth, String simple, long anchor) {
            if (idx < 0) return;
            long v = e.field(o, idx);
            if (v == 0) return;
            tags.putIfAbsent(v, tag);
            add(v, serial, depth + 1, simple + "." + tag, true, anchor, origin.get(o.id));
        }

        /** Where an object near a thread sits, for people: the code holding it, and the field it was reached through. */
        private String at(long id) {
            String from = origin.get(id), w = ctx.get(id);
            if (from == null) return w;
            return w == null || w.equals("yerel değişken") ? from + " yerel değişkeni" : from + " · " + w;
        }

        private String decode(Obj a, int coder) {
            byte[] b = a.raw;
            if (a.primType == CHAR) return new String(b, StandardCharsets.UTF_16BE);
            if (a.primType != BYTE) return "";
            return coder == 1 ? new String(b, StandardCharsets.UTF_16LE) : new String(b, StandardCharsets.ISO_8859_1);
        }
    }

    // ---------------------------------------------------------------- the report

    private String chainText(Target t) {
        StringBuilder sb = new StringBuilder();
        for (int i = t.links.size() - 1; i >= 0; i--) sb.append(e.name(t.links.get(i).classKey)).append('.').append(t.links.get(i).via).append(" → ");
        return sb.append(e.name(t.classKey)).toString();
    }

    private List<Map<String, Object>> chain(Target t) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = t.links.size() - 1; i >= 0; i--) {
            Link l = t.links.get(i);
            out.add(Map.of("class", e.name(l.classKey), "via", l.via));
        }
        out.add(Map.of("class", e.name(t.classKey), "via", ""));
        return out;
    }

    private String holderName(String key) {
        if (key == null) return "Bilinmiyor";
        if (key.startsWith("thread:")) {
            int s = Integer.parseInt(key.substring(7));
            Facts f = ex == null ? null : ex.facts.get(s);
            return f != null && f.name != null ? f.name : "Thread #" + s;
        }
        if (key.startsWith("static:")) return key.substring(7);
        return switch (key) {
            case "jni" -> "JNI global referansları";
            case "class" -> "Sistem sınıfları";
            case "monitor" -> "Kilit nesneleri";
            case "none" -> "Erişilemeyen nesneler";
            case "cycle", "long", "unresolved" -> "Köke ulaşılamadı";
            default -> "Diğer kökler";
        };
    }

    private Map<String, Object> report(boolean partialResult) {
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, Object> sum = new LinkedHashMap<>();
        sum.put("file", e.file.getFileName().toString());
        sum.put("file_bytes", e.fileSize);
        sum.put("dump_time", e.dumpTime > 0 ? Instant.ofEpochMilli(e.dumpTime).toString() : null);
        sum.put("id_size", e.idSize);
        sum.put("objects", e.objects);
        sum.put("heap_bytes", e.heapBytes);
        sum.put("classes", e.classes.size());
        sum.put("threads", e.threadObjs.size());
        sum.put("gc_roots", e.roots.size());
        sum.put("passes", e.passes);
        sum.put("reader_threads", e.threads);
        sum.put("seconds", (System.currentTimeMillis() - started) / 1000.0);
        sum.put("masked", mask);
        sum.put("pass_seconds", new ArrayList<>(e.passSeconds));
        sum.put("peak_rss_bytes", peakRss());
        out.put("partial", partialResult);
        out.put("summary", sum);

        List<Map<String, Object>> cls = new ArrayList<>();
        List<Map.Entry<Long, long[]>> h = new ArrayList<>();
        e.hist.forEach((k, v) -> h.add(Map.entry(k, v)));
        h.sort((a, b) -> Long.compare(b.getValue()[1], a.getValue()[1]));
        for (int i = 0; i < Math.min(30, h.size()); i++) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", e.name(h.get(i).getKey()));
            m.put("count", h.get(i).getValue()[0]);
            m.put("bytes", h.get(i).getValue()[1]);
            cls.add(m);
        }
        out.put("classes", cls);

        if (partialResult) {
            List<Map<String, Object>> objs = new ArrayList<>();
            for (int i = 0; i < Math.min(25, e.top.size()); i++) {
                Engine.Top t = e.top.get(i);
                objs.add(new LinkedHashMap<>(Map.of("class", e.name(t.key()), "shallow", t.size())));
            }
            out.put("objects", objs);
            return out;
        }

        // a target whose chain passes through another target is part of what that one keeps alive
        Map<String, double[]> bytes = new LinkedHashMap<>();
        Map<String, List<Target>> items = new LinkedHashMap<>();
        for (Target t : targets.values()) {
            boolean covered = false;
            for (Target o : targets.values()) if (o != t && !o.sample && t.path.contains(o.id)) { covered = true; break; }
            double b = covered ? 0 : value(t);
            String key = t.holder == null ? "unresolved" : t.holder;
            bytes.computeIfAbsent(key, k -> new double[1])[0] += b;
            if (!covered) items.computeIfAbsent(key, k -> new ArrayList<>()).add(t);
        }
        List<String> keys = new ArrayList<>(bytes.keySet());
        keys.removeIf(k -> bytes.get(k)[0] <= 0);
        keys.sort((a, b) -> Double.compare(bytes.get(b)[0], bytes.get(a)[0]));
        List<Map<String, Object>> holders = new ArrayList<>();
        Causes causes = new Causes(this);
        for (String k : keys.subList(0, Math.min(10, keys.size()))) {
            Map<String, Object> m = new LinkedHashMap<>();
            double b = Math.min(bytes.get(k)[0], e.heapBytes);
            m.put("key", k);
            m.put("kind", k.contains(":") ? k.substring(0, k.indexOf(':')) : k);
            m.put("name", holderName(k));
            m.put("bytes", (long) b);
            m.put("share", e.heapBytes > 0 ? b / e.heapBytes : 0);
            if (k.startsWith("thread:")) {
                int s = Integer.parseInt(k.substring(7));
                Facts f = ex.facts.get(s);
                Map<String, Object> th = new LinkedHashMap<>();
                th.put("serial", s);
                th.put("name", f != null ? f.name : null);
                th.put("step", f != null ? f.step : null);
                th.put("job", f != null ? f.job : null);
                List<Map<String, Object>> sql = new ArrayList<>();
                if (f != null) f.sql.forEach((q, w) -> sql.add(new LinkedHashMap<>(Map.of("text", q, "where", w == null ? "" : w))));
                th.put("sql", sql);
                th.put("frames", stack(s, 30));
                m.put("thread", th);
            }
            List<Map<String, Object>> its = new ArrayList<>();
            List<Target> ts = items.getOrDefault(k, List.of());
            ts.sort((a, b2) -> Double.compare(b2.sample ? 0 : b2.estimate, a.sample ? 0 : a.estimate));
            // objects that took the same way to the same root (array slots aside) are shown once, with how many they were
            Map<String, Map<String, Object>> shapes = new LinkedHashMap<>();
            for (Target t : ts) {
                Map<String, Object> it = item(t);
                String shape = t.sample + "|" + it.get("chain_text").toString().replaceAll("× [0-9.]+", "×").replaceAll("\\[[0-9]+\\]", "[]") + "|" + it.get("root");
                Map<String, Object> seen = shapes.get(shape);
                if (seen != null) {
                    seen.put("samples", (Integer) seen.get("samples") + 1);
                    if (!t.sample) {
                        seen.put("estimate", (Long) seen.get("estimate") + (long) t.estimate);
                        seen.put("shallow", (Long) seen.get("shallow") + t.shallow);
                    }
                    continue;
                }
                it.put("samples", 1);
                shapes.put(shape, it);
            }
            for (Map<String, Object> it : shapes.values()) if (its.size() < 8) its.add(it);
            m.put("items", its);
            m.put("cause", causes.build(k, ts, k.startsWith("thread:") ? ex.facts.get(Integer.parseInt(k.substring(7))) : null,
                    k.startsWith("thread:") ? stack(Integer.parseInt(k.substring(7)), 60) : null));
            holders.add(m);
        }
        out.put("holders", holders);
        double attributed = 0;
        for (String k : keys) if (k.startsWith("thread:") || k.startsWith("static:")) attributed += bytes.get(k)[0];
        sum.put("attributed_bytes", (long) Math.min(attributed, e.heapBytes));

        List<Map<String, Object>> objs = new ArrayList<>();
        for (Target t : targets.values()) if (!t.sample && objs.size() < 25) objs.add(item(t));
        out.put("objects", objs);

        List<Map<String, Object>> dom = new ArrayList<>();
        samplesOf.forEach((k, n) -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("class", e.name(k));
            m.put("count", e.hist.get(k)[0]);
            m.put("bytes", e.hist.get(k)[1]);
            List<Map<String, Object>> sm = new ArrayList<>();
            for (Target t : targets.values()) if (t.sample && t.classKey == k) sm.add(item(t));
            m.put("samples", sm);
            dom.add(m);
        });
        dom.sort((a, b) -> Long.compare((Long) b.get("bytes"), (Long) a.get("bytes")));
        out.put("dominant", dom);

        out.put("notes", List.of(
                "Boyutlar hprof verisinden hesaplanan yaklaşık değerlerdir (64-bit, nesne başlığı dahil).",
                "Tutulan bellek, büyük nesnelerin referans verdiği nesnelerden dört seviye derinliğe kadar alınan örneklerle tahmin edilir; tam retained size değildir.",
                "Bir nesneye birden çok yerden erişiliyorsa ilk bulunan sahip gösterilir.",
                "Heap dump anlık bir görüntüdür: çalışıp bitmiş ve bellekten silinmiş sorgu ve servis çağrıları sayılamaz; sorgu, yanıt ve satır sayıları bellekte hâlâ duran nesnelerden çıkar.",
                "Verinin hangi sorgudan geldiği, tablo adı ile eleman sınıfının adı benzerliğinden çıkarılır; kesin değildir."));
        return out;
    }

    /** Highest resident memory of this JVM so far, from /proc (Linux); null elsewhere. */
    static Long peakRss() {
        try {
            for (String l : java.nio.file.Files.readAllLines(java.nio.file.Path.of("/proc/self/status")))
                if (l.startsWith("VmHWM:")) return Long.parseLong(l.replaceAll("[^0-9]", "")) * 1024;
        } catch (IOException | RuntimeException ignored) { }
        return null;
    }

    private Map<String, Object> item(Target t) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("class", e.name(t.classKey));
        m.put("shallow", t.shallow);
        m.put("estimate", t.sample ? null : (long) t.estimate);
        m.put("sample", t.sample);
        m.put("holder", holderName(t.holder));
        m.put("root", t.root != null ? t.root : t.end);
        m.put("chain", chain(t));
        m.put("chain_text", chainText(t));
        // the collection the object sits in, nearest first: how many elements, and of what
        for (int i = 0; i < t.links.size(); i++) {
            Link l = t.links.get(i);
            Long n = l.id == 0 ? null : collSize.get(l.id);
            if (n == null || !isCollection(l.classKey)) continue;
            m.put("collection", e.name(l.classKey));
            m.put("count", n);
            for (int j = i - 1; j >= -1; j--) {
                String c = j >= 0 ? e.name(t.links.get(j).classKey) : e.name(t.classKey);
                if (!Causes.internal(c)) { m.put("element", c); break; }
            }
            break;
        }
        return m;
    }
}
