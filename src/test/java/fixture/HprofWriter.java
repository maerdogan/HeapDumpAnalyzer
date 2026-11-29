package fixture;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

/**
 * Writes a synthetic hprof file of any size, laid out the way HotSpot (JDK 17) writes one, without needing that much memory:
 * a batch server running out of memory, with known answers to check the analyzer against.
 *
 * - batch-worker-1: invoiceExportJob / readInvoices, an ArrayList of invoices in a local variable (the largest holder), read by one
 *   Oracle statement (through a Hikari proxy) with fetch size 10; the step has read every invoice and committed nothing
 * - batch-worker-2: customerSyncJob / loadCustomers, 120 ArrayLists of customers in one ArrayList (the same query run 120 times),
 *   three open PostgreSQL statements of that query with fetchSize 0, a Hibernate session managing every customer
 * - static com.acme.cache.ReferenceCache.ENTRIES: a HashMap of byte[] entries
 * - report-worker: a LinkedList of rows (a linked structure, with no large array), 40 HTTP responses of the same URL with JSON
 *   bodies, and a Jackson ArrayNode of 250 000 elements
 *
 * Usage: HprofWriter out.hprof [gigabytes, default 20]
 */
public final class HprofWriter {
    static final int ID = 8;
    static final int OBJ = 2, BOOL = 4, BYTE = 8, INT = 10, LONG = 11;

    final FileChannel ch;
    final ByteBuffer out = ByteBuffer.allocate(16 << 20);
    final ByteBuffer seg = ByteBuffer.allocate(8 << 20);
    long written;
    long nextUtf = 0x1000, nextClass = 0x10_0000_0000L;
    int nextSerial = 1;

    HprofWriter(Path p) throws IOException {
        ch = FileChannel.open(p, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
    }

    // ------------------------------------------------------------ raw output

    void flushOut() throws IOException {
        out.flip();
        while (out.hasRemaining()) written += ch.write(out);
        out.clear();
    }

    void room(ByteBuffer b, int n) throws IOException {
        if (b == out && out.remaining() < n) flushOut();
    }

    void record(int tag, byte[] body) throws IOException {
        room(out, 9 + body.length);
        out.put((byte) tag).putInt(0).putInt(body.length).put(body);
    }

    /** Sub-records go into the current heap dump segment; a sub-record larger than the segment buffer gets a segment of its own. */
    ByteBuffer sub(int len) throws IOException {
        if (seg.remaining() < len) {
            endSegment();
            if (len > seg.capacity()) return null;
        }
        return seg;
    }

    void endSegment() throws IOException {
        if (seg.position() == 0) return;
        seg.flip();
        room(out, 9);
        out.put((byte) 0x1C).putInt(0).putInt(seg.remaining());
        while (seg.hasRemaining()) {
            if (!out.hasRemaining()) flushOut();
            int n = Math.min(out.remaining(), seg.remaining());
            ByteBuffer slice = seg.slice(seg.position(), n);
            out.put(slice);
            seg.position(seg.position() + n);
        }
        seg.clear();
    }

    // ------------------------------------------------------------ names, classes, frames

    long utf8(String s) throws IOException {
        long id = nextUtf++;
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        ByteBuffer body = ByteBuffer.allocate(ID + b.length).putLong(id).put(b);
        record(0x01, body.array());
        return id;
    }

    record Cls(long id, int serial, String name) {}

    final List<long[]> classDumps = new ArrayList<>(); // written later inside the heap dump
    final List<Object[]> classBodies = new ArrayList<>();

    Cls cls(String jvmName, long superId, String[] fields, int[] types, String[] statics, long[] staticValues) throws IOException {
        long cid = nextClass; nextClass += 0x100;
        int serial = nextSerial++;
        long nameId = utf8(jvmName);
        ByteBuffer body = ByteBuffer.allocate(4 + ID + 4 + ID).putInt(serial).putLong(cid).putInt(0).putLong(nameId);
        record(0x02, body.array());
        long[] fieldNames = new long[fields.length];
        for (int i = 0; i < fields.length; i++) fieldNames[i] = utf8(fields[i]);
        long[] staticNames = new long[statics.length];
        for (int i = 0; i < statics.length; i++) staticNames[i] = utf8(statics[i]);
        int instSize = 0;
        for (int t : types) instSize += size(t);
        classBodies.add(new Object[]{cid, superId, fieldNames, types, staticNames, staticValues, instSize});
        return new Cls(cid, serial, jvmName);
    }

    Cls cls(String jvmName, String[] fields, int[] types) throws IOException { return cls(jvmName, 0, fields, types, new String[0], new long[0]); }

    static int size(int t) { return switch (t) { case OBJ, LONG -> 8; case INT -> 4; default -> 1; }; }

    void writeClassDumps() throws IOException {
        for (Object[] c : classBodies) {
            long cid = (long) c[0], sup = (long) c[1];
            long[] fn = (long[]) c[2]; int[] ft = (int[]) c[3]; long[] sn = (long[]) c[4]; long[] sv = (long[]) c[5];
            int len = 1 + ID + 4 + ID * 6 + 4 + 2 + 2 + sn.length * (ID + 1 + ID) + 2 + fn.length * (ID + 1);
            ByteBuffer b = sub(len);
            b.put((byte) 0x20).putLong(cid).putInt(0).putLong(sup).putLong(0).putLong(0).putLong(0).putLong(0).putLong(0).putInt((int) c[6]).putShort((short) 0);
            b.putShort((short) sn.length);
            for (int i = 0; i < sn.length; i++) b.putLong(sn[i]).put((byte) OBJ).putLong(sv[i]);
            b.putShort((short) fn.length);
            for (int i = 0; i < fn.length; i++) b.putLong(fn[i]).put((byte) ft[i]);
        }
    }

    long frame(String method, String source, int classSerial, int line) throws IOException {
        long fid = nextUtf++;
        long m = utf8(method), sig = utf8("()V"), src = utf8(source);
        ByteBuffer b = ByteBuffer.allocate(ID * 4 + 8).putLong(fid).putLong(m).putLong(sig).putLong(src).putInt(classSerial).putInt(line);
        record(0x04, b.array());
        return fid;
    }

    void trace(int serial, int thread, long... frames) throws IOException {
        ByteBuffer b = ByteBuffer.allocate(12 + ID * frames.length).putInt(serial).putInt(thread).putInt(frames.length);
        for (long f : frames) b.putLong(f);
        record(0x05, b.array());
    }

    // ------------------------------------------------------------ heap objects

    void instance(long id, Cls c, long... values) throws IOException {
        int[] types = (int[]) classBodies.stream().filter(x -> (long) x[0] == c.id()).findFirst().orElseThrow()[3];
        instance(id, c.id(), types, values);
    }

    void instance(long id, long classId, int[] types, long... values) throws IOException {
        int n = 0;
        for (int t : types) n += size(t);
        ByteBuffer b = sub(1 + ID + 4 + ID + 4 + n);
        b.put((byte) 0x21).putLong(id).putInt(0).putLong(classId).putInt(n);
        for (int i = 0; i < types.length; i++) {
            switch (types[i]) {
                case OBJ, LONG -> b.putLong(values[i]);
                case INT -> b.putInt((int) values[i]);
                default -> b.put((byte) values[i]);
            }
        }
    }

    void bytes(long id, byte[] data) throws IOException {
        ByteBuffer b = sub(1 + ID + 4 + 4 + 1 + data.length);
        b.put((byte) 0x23).putLong(id).putInt(0).putInt(data.length).put((byte) BYTE).put(data);
    }

    void bytes(long id, int len, byte fill) throws IOException {
        ByteBuffer b = sub(1 + ID + 4 + 4 + 1 + len);
        b.put((byte) 0x23).putLong(id).putInt(0).putInt(len).put((byte) BYTE);
        for (int i = 0; i < len; i++) b.put(fill);
    }

    interface Elem { long at(long i); }

    /** An object array; a large one is streamed into a segment of its own. */
    void objArray(long id, long arrayClass, long n, Elem e) throws IOException {
        long len = 1 + ID + 4 + 4 + ID + n * ID;
        ByteBuffer b = len <= seg.capacity() ? sub((int) len) : null;
        if (b != null) {
            b.put((byte) 0x22).putLong(id).putInt(0).putInt((int) n).putLong(arrayClass);
            for (long i = 0; i < n; i++) b.putLong(e.at(i));
            return;
        }
        endSegment();
        room(out, 9 + 25);
        out.put((byte) 0x1C).putInt(0).putInt((int) len);
        out.put((byte) 0x22).putLong(id).putInt(0).putInt((int) n).putLong(arrayClass);
        for (long i = 0; i < n; i++) {
            if (out.remaining() < ID) flushOut();
            out.putLong(e.at(i));
        }
    }

    void root(int tag, long id, int... rest) throws IOException {
        ByteBuffer b = sub(1 + ID + rest.length * 4);
        b.put((byte) tag).putLong(id);
        for (int r : rest) b.putInt(r);
    }

    // ------------------------------------------------------------ strings

    long nextObj = 0x7_0000_0000L;

    long newId() { long id = nextObj; nextObj += 8; return id; }

    Cls string, thread;

    long string(String s) throws IOException {
        long sid = newId(), vid = newId();
        bytes(vid, s.getBytes(StandardCharsets.ISO_8859_1));
        instance(sid, string.id(), new int[]{OBJ, BYTE, INT}, vid, 0, 0);
        return sid;
    }

    // ------------------------------------------------------------ the scenario

    public static void main(String[] a) throws IOException {
        Path p = Path.of(a[0]);
        double gb = a.length > 1 ? Double.parseDouble(a[1]) : 20;
        long t0 = System.currentTimeMillis();
        HprofWriter w = new HprofWriter(p);
        w.run(gb);
        System.out.printf("%s: %.1f GB in %.0f s%n", p, w.written / 1e9, (System.currentTimeMillis() - t0) / 1000.0);
    }

    void run(double gb) throws IOException {
        out.put("JAVA PROFILE 1.0.2".getBytes(StandardCharsets.US_ASCII)).put((byte) 0).putInt(ID).putLong(System.currentTimeMillis());

        // shares of the file: invoices 50 %, customers 22 %, static cache 8 %, linked list 15 %
        long total = (long) (gb * 1e9);
        long invoices = (long) (total * 0.50 / 261), customers = (long) (total * 0.22 / 800), cache = (long) (total * 0.08 / 1600), rows = (long) (total * 0.15 / 167);

        Cls object = cls("java/lang/Object", new String[0], new int[0]);
        string = cls("java/lang/String", object.id(), new String[]{"value", "coder", "hash"}, new int[]{OBJ, BYTE, INT}, new String[0], new long[0]);
        thread = cls("java/lang/Thread", object.id(), new String[]{"name", "daemon", "tid"}, new int[]{OBJ, BOOL, LONG}, new String[0], new long[0]);
        Cls objArr = cls("[Ljava/lang/Object;", new String[0], new int[0]);
        Cls arrayList = cls("java/util/ArrayList", object.id(), new String[]{"elementData", "size"}, new int[]{OBJ, INT}, new String[0], new long[0]);
        Cls hashMap = cls("java/util/HashMap", object.id(), new String[]{"table", "size"}, new int[]{OBJ, INT}, new String[0], new long[0]);
        Cls node = cls("java/util/HashMap$Node", object.id(), new String[]{"hash", "key", "value", "next"}, new int[]{INT, OBJ, OBJ, OBJ}, new String[0], new long[0]);
        Cls nodeArr = cls("[Ljava/util/HashMap$Node;", new String[0], new int[0]);
        Cls linkedList = cls("java/util/LinkedList", object.id(), new String[]{"first", "last", "size"}, new int[]{OBJ, OBJ, INT}, new String[0], new long[0]);
        Cls lnode = cls("java/util/LinkedList$Node", object.id(), new String[]{"item", "next", "prev"}, new int[]{OBJ, OBJ, OBJ}, new String[0], new long[0]);
        Cls invoice = cls("com/acme/billing/Invoice", object.id(), new String[]{"no", "amount", "payload", "customerId"}, new int[]{OBJ, OBJ, OBJ, LONG}, new String[0], new long[0]);
        Cls money = cls("com/acme/billing/Money", object.id(), new String[]{"unscaled", "scale", "currency"}, new int[]{LONG, INT, OBJ}, new String[0], new long[0]);
        Cls customer = cls("com/acme/crm/Customer", object.id(), new String[]{"id", "name", "data"}, new int[]{LONG, OBJ, OBJ}, new String[0], new long[0]);
        Cls jobInstance = cls("org/springframework/batch/core/JobInstance", object.id(), new String[]{"jobName"}, new int[]{OBJ}, new String[0], new long[0]);
        Cls jobExecution = cls("org/springframework/batch/core/JobExecution", object.id(), new String[]{"jobInstance"}, new int[]{OBJ}, new String[0], new long[0]);
        Cls stepExecution = cls("org/springframework/batch/core/StepExecution", object.id(), new String[]{"stepName", "jobExecution", "readCount", "writeCount", "commitCount"}, new int[]{OBJ, OBJ, LONG, LONG, LONG}, new String[0], new long[0]);
        Cls hikari = cls("com/zaxxer/hikari/pool/HikariProxyPreparedStatement", object.id(), new String[]{"delegate"}, new int[]{OBJ}, new String[0], new long[0]);
        Cls t4c = cls("oracle/jdbc/driver/T4CPreparedStatement", object.id(), new String[]{"sqlObject", "defaultRowPrefetch"}, new int[]{OBJ, INT}, new String[0], new long[0]);
        Cls oraSql = cls("oracle/jdbc/driver/OracleSql", object.id(), new String[]{"originalSql"}, new int[]{OBJ}, new String[0], new long[0]);
        Cls pgStmt = cls("org/postgresql/jdbc/PgPreparedStatement", object.id(), new String[]{"sql", "fetchSize", "firstUnclosedResult"}, new int[]{OBJ, INT, OBJ}, new String[0], new long[0]);
        Cls pgRs = cls("org/postgresql/jdbc/PgResultSet", object.id(), new String[]{"rows"}, new int[]{OBJ}, new String[0], new long[0]);
        Cls pctx = cls("org/hibernate/engine/internal/StatefulPersistenceContext", object.id(), new String[]{"entitiesByKey"}, new int[]{OBJ}, new String[0], new long[0]);
        Cls httpResp = cls("jdk/internal/net/http/HttpResponseImpl", object.id(), new String[]{"uri", "body"}, new int[]{OBJ, OBJ}, new String[0], new long[0]);
        Cls uri = cls("java/net/URI", object.id(), new String[]{"string"}, new int[]{OBJ}, new String[0], new long[0]);
        Cls arrayNode = cls("com/fasterxml/jackson/databind/node/ArrayNode", object.id(), new String[]{"_children"}, new int[]{OBJ}, new String[0], new long[0]);
        long cacheMap = 0x6_0000_0000L;
        Cls refCache = cls("com/acme/cache/ReferenceCache", object.id(), new String[0], new int[0], new String[]{"ENTRIES"}, new long[]{cacheMap});

        Cls invoiceReader = cls("com/acme/batch/InvoiceReader", new String[0], new int[0]);
        Cls customerLoader = cls("com/acme/batch/CustomerLoader", new String[0], new int[0]);
        Cls reportWriter = cls("com/acme/report/ReportWriter", new String[0], new int[0]);
        Cls tasklet = cls("org/springframework/batch/core/step/tasklet/TaskletStep", new String[0], new int[0]);
        Cls threadCls = thread;

        // stacks
        long f1a = frame("readAll", "InvoiceReader.java", invoiceReader.serial(), 88), f1b = frame("doExecute", "TaskletStep.java", tasklet.serial(), 407), f1c = frame("run", "Thread.java", threadCls.serial(), 833);
        long f2a = frame("loadAll", "CustomerLoader.java", customerLoader.serial(), 142), f2b = frame("doExecute", "TaskletStep.java", tasklet.serial(), 407), f2c = frame("run", "Thread.java", threadCls.serial(), 833);
        long f3a = frame("collect", "ReportWriter.java", reportWriter.serial(), 57), f3c = frame("run", "Thread.java", threadCls.serial(), 833);
        long f4 = frame("main", "Main.java", invoiceReader.serial(), 12);
        trace(101, 1, f1a, f1b, f1c);
        trace(102, 2, f2a, f2b, f2c);
        trace(103, 3, f3a, f3c);
        trace(104, 4, f4);
        flushOut();

        writeClassDumps();
        long currency = string("TRY"); // shared by every invoice

        // batch-worker-1: invoices. ids by formula, so the array needs no list of them
        final long INV = 0x10_0000_0000_0L;
        byte[] payload = new byte[64];
        for (long i = 0; i < invoices; i++) {
            long base = INV + i * 64;
            byte[] no = String.format("INV-%010d", i).getBytes(StandardCharsets.ISO_8859_1);
            bytes(base + 16, no);
            instance(base + 8, string.id(), new int[]{OBJ, BYTE, INT}, base + 16, 0, 0);
            instance(base + 24, money.id(), new int[]{LONG, INT, OBJ}, i * 37, 2, currency);
            bytes(base + 32, payload);
            instance(base, invoice.id(), new int[]{OBJ, OBJ, OBJ, LONG}, base + 8, base + 24, base + 32, i % 50_000);
            if ((i & 0xFFFFF) == 0) progress("invoices", i, invoices);
        }
        long invArr = newId(), invList = newId();
        objArray(invArr, objArr.id(), invoices, i -> INV + i * 64);
        instance(invList, arrayList.id(), new int[]{OBJ, INT}, invArr, invoices);

        // batch-worker-2: customers, the result of one query run 120 times, each result list kept in an outer list
        final long CUS = 0x20_0000_0000_0L;
        for (long k = 0; k < customers; k++) {
            long base = CUS + k * 64;
            byte[] key = String.format("C%09d", k).getBytes(StandardCharsets.ISO_8859_1);
            bytes(base + 16, key);
            instance(base + 8, string.id(), new int[]{OBJ, BYTE, INT}, base + 16, 0, 0);
            byte[] nm = String.format("Customer %d Ltd.", k).getBytes(StandardCharsets.ISO_8859_1);
            bytes(base + 40, nm);
            instance(base + 32, string.id(), new int[]{OBJ, BYTE, INT}, base + 40, 0, 0);
            bytes(base + 48, 512, (byte) 7);
            instance(base + 24, customer.id(), new int[]{LONG, OBJ, OBJ}, k, base + 32, base + 48);
            if ((k & 0xFFFFF) == 0) progress("customers", k, customers);
        }
        final int LISTS = 120;
        long[] inner = new long[LISTS];
        for (int j = 0; j < LISTS; j++) {
            long from = customers * j / LISTS, to = customers * (j + 1) / LISTS;
            long arr = newId();
            inner[j] = newId();
            objArray(arr, objArr.id(), to - from, i -> CUS + (from + i) * 64 + 24);
            instance(inner[j], arrayList.id(), new int[]{OBJ, INT}, arr, to - from);
        }
        long outerArr = newId(), cusLists = newId();
        objArray(outerArr, objArr.id(), LISTS, i -> inner[(int) i]);
        instance(cusLists, arrayList.id(), new int[]{OBJ, INT}, outerArr, LISTS);

        // static cache
        final long CAC = 0x30_0000_0000_0L;
        long cslots = Long.highestOneBit(Math.max(1, cache)) * 4;
        for (long k = 0; k < cache; k++) {
            long base = CAC + k * 64;
            bytes(base + 16, String.format("ref-%08d", k).getBytes(StandardCharsets.ISO_8859_1));
            instance(base + 8, string.id(), new int[]{OBJ, BYTE, INT}, base + 16, 0, 0);
            bytes(base + 24, 1500, (byte) 1);
            instance(base, node.id(), new int[]{INT, OBJ, OBJ, OBJ}, k, base + 8, base + 24, 0);
        }
        long cacheTable = newId();
        objArray(cacheTable, nodeArr.id(), cslots, s -> s % 2 == 0 && s / 2 < cache ? CAC + (s / 2) * 64 : 0);
        instance(cacheMap, hashMap.id(), new int[]{OBJ, INT}, cacheTable, cache);

        // report-worker: a linked list of rows
        final long ROW = 0x40_0000_0000_0L;
        for (long k = 0; k < rows; k++) {
            long base = ROW + k * 32;
            bytes(base + 8, 100, (byte) 2);
            instance(base, lnode.id(), new int[]{OBJ, OBJ, OBJ}, base + 8, k + 1 < rows ? base + 32 : 0, k > 0 ? base - 32 : 0);
        }
        long list = newId();
        instance(list, linkedList.id(), new int[]{OBJ, OBJ, INT}, ROW, ROW + (rows - 1) * 32, rows);

        // report-worker: 40 responses of the same service, each with a JSON body of 300 KB, and a large JSON tree
        byte[] json = new byte[300 * 1024];
        byte[] head = "{\"rows\":[".getBytes(StandardCharsets.ISO_8859_1);
        java.util.Arrays.fill(json, (byte) '1');
        System.arraycopy(head, 0, json, 0, head.length);
        final int PAGES = 40;
        long[] resp = new long[PAGES];
        for (int j = 0; j < PAGES; j++) {
            long vid = newId(), body = newId(), u = newId();
            bytes(vid, json);
            instance(body, string.id(), new int[]{OBJ, BYTE, INT}, vid, 0, 0);
            instance(u, uri.id(), new int[]{OBJ}, string("https://reports.acme.local/v1/daily?region=EU&token=abc123"));
            resp[j] = newId();
            instance(resp[j], httpResp.id(), new int[]{OBJ, OBJ}, u, body);
        }
        long pagesArr = newId(), pages = newId();
        objArray(pagesArr, objArr.id(), PAGES, i -> resp[(int) i]);
        instance(pages, arrayList.id(), new int[]{OBJ, INT}, pagesArr, PAGES);
        long nodeKids = newId(), tree = newId();
        instance(nodeKids, arrayList.id(), new int[]{OBJ, INT}, 0, 250_000);
        instance(tree, arrayNode.id(), new int[]{OBJ}, nodeKids);

        // batch metadata, readers with their SQL, threads
        long step1 = newId(), step2 = newId(), exec1 = newId(), exec2 = newId(), job1 = newId(), job2 = newId(), r1 = newId(), pc = newId();
        instance(job1, jobInstance.id(), new int[]{OBJ}, string("invoiceExportJob"));
        instance(job2, jobInstance.id(), new int[]{OBJ}, string("customerSyncJob"));
        instance(exec1, jobExecution.id(), new int[]{OBJ}, job1);
        instance(exec2, jobExecution.id(), new int[]{OBJ}, job2);
        instance(step1, stepExecution.id(), new int[]{OBJ, OBJ, LONG, LONG, LONG}, string("readInvoices"), exec1, invoices, 0, 0);
        instance(step2, stepExecution.id(), new int[]{OBJ, OBJ, LONG, LONG, LONG}, string("loadCustomers"), exec2, customers, customers, 0);
        // invoices: one Oracle statement behind a Hikari proxy, fetch size 10
        long ora = newId(), osql = newId();
        instance(osql, oraSql.id(), new int[]{OBJ}, string("SELECT I.ID, I.NO, I.AMOUNT, I.PAYLOAD FROM INVOICE I WHERE I.PERIOD = '2026-11' AND I.STATUS = 3 ORDER BY I.ID"));
        instance(ora, t4c.id(), new int[]{OBJ, INT}, osql, 10);
        instance(r1, hikari.id(), new int[]{OBJ}, ora);
        // customers: three statements of the same query left open, fetchSize 0, each with its result set
        long[] pg = new long[3];
        for (int j = 0; j < 3; j++) {
            long rs = newId(), rsRows = newId();
            instance(rsRows, arrayList.id(), new int[]{OBJ, INT}, 0, 46_000);
            instance(rs, pgRs.id(), new int[]{OBJ}, rsRows);
            pg[j] = newId();
            instance(pg[j], pgStmt.id(), new int[]{OBJ, INT, OBJ}, string("SELECT C.ID, C.NAME, C.DATA FROM CUSTOMER C WHERE C.REGION = 'EU' AND C.UPDATED_AT > 1764547200"), 0, rs);
        }
        long pcMap = newId();
        instance(pcMap, hashMap.id(), new int[]{OBJ, INT}, 0, customers);
        instance(pc, pctx.id(), new int[]{OBJ}, pcMap);
        String[] names = {"batch-worker-1", "batch-worker-2", "report-worker", "main"};
        long[] threads = new long[4];
        for (int i = 0; i < 4; i++) { threads[i] = newId(); instance(threads[i], thread.id(), new int[]{OBJ, BOOL, LONG}, string(names[i]), 0, i + 1); }

        // roots, at the end as HotSpot writes them
        for (int i = 0; i < 4; i++) root(0x08, threads[i], i + 1, 101 + i);
        root(0x03, invList, 1, 0); root(0x03, r1, 1, 0); root(0x03, step1, 1, 1);
        root(0x03, cusLists, 2, 0); root(0x03, pc, 2, 0); root(0x03, step2, 2, 1);
        for (long x : pg) root(0x03, x, 2, 0);
        root(0x03, list, 3, 0); root(0x03, pages, 3, 0); root(0x03, tree, 3, 0);
        for (long[] c : new long[][]{{refCache.id()}, {string.id()}, {thread.id()}}) root(0x05, c[0]);
        endSegment();
        record(0x2C, new byte[0]);
        flushOut();
        ch.close();
    }

    long lastPrint;
    void progress(String what, long i, long n) {
        long now = System.currentTimeMillis();
        if (now - lastPrint > 10_000) { System.out.printf("%s %d / %d, %.1f GB written%n", what, i, n, written / 1e9); lastPrint = now; }
    }
}
