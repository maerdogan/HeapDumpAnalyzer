package io.heapanalyzer;

import io.heapanalyzer.Analysis.*;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Why a holder keeps so much: the collections its memory sits in (with element counts), the queries, services and JSON documents near its
 * thread (how many times each is still in memory, fetch sizes, rows), the Spring Batch step counters and the ORM session, and plain
 * sentences that tie them together. Everything comes from objects still in the heap: a query that ran and left nothing behind is not seen.
 */
final class Causes {
    private static final Set<String> SQL_KINDS = Set.of("statement", "resultset", "query");
    private final Analysis a;
    private final Engine e;

    Causes(Analysis a) { this.a = a; this.e = a.e; }

    /** Memory under one collection: the inner one, or the outer one when the data sits in a collection of collections. */
    static final class Row {
        long key;
        String cls, outerCls, where, sql;
        boolean sqlSure;
        long size = -1, outerSize = -1;
        final List<Long> innerSizes = new ArrayList<>();
        final Set<Long> innerSeen = new HashSet<>();
        final Map<String, Integer> elems = new HashMap<>();
        double bytes;

        long count() {
            if (outerCls == null) return size;
            if (innerSizes.isEmpty() || outerSize < 0) return -1;
            double avg = innerSizes.stream().mapToLong(Long::longValue).average().orElse(0);
            return Math.round(avg * outerSize);
        }

        String element() {
            return elems.entrySet().stream().max(Map.Entry.comparingByValue()).map(Map.Entry::getKey).orElse(null);
        }
    }

    static final class Group {
        final String kind, text;
        String where, mapping;
        int statements, resultSets, queries, responses, copies, runs;
        long fetchSize = -1, rows = -1, bodyBytes;
        Group(String kind, String text) { this.kind = kind; this.text = text; }
        /** How many times the query or call is still in memory: separate statements/responses (a proxy and its delegate count once), or copies of its text. */
        int inMemory() { return Math.max(runs, copies); }
    }

    Map<String, Object> build(String key, List<Target> items, Facts f, List<String> frames) {
        long heap = e.heapBytes;
        List<Row> rows = rows(items);
        double total = 0;
        for (Target t : items) total += a.value(t);
        Map<String, Group> sql = new LinkedHashMap<>(), http = new LinkedHashMap<>();
        Map<String, String> maps = new LinkedHashMap<>();
        List<Src> json = new ArrayList<>();
        long entities = -1;
        List<Text> texts = new ArrayList<>();
        if (f != null) {
            propagate(f);
            for (Src s : f.srcs.values()) {
                switch (s.kind) {
                    case "statement", "resultset", "query" -> {
                        for (String q : s.sql) {
                            Group g = sql.computeIfAbsent(q, k -> new Group("SQL", k));
                            if (g.where == null) g.where = s.where;
                            Src p = f.srcs.get(s.parent);
                            if (p == null || !SQL_KINDS.contains(p.kind)) g.runs++;
                            if (s.kind.equals("statement")) g.statements++;
                            else if (s.kind.equals("resultset")) g.resultSets++;
                            else g.queries++;
                            if (s.fetchSize >= 0) g.fetchSize = g.fetchSize < 0 ? s.fetchSize : Math.max(g.fetchSize, s.fetchSize);
                            g.rows = Math.max(g.rows, s.rows);
                            break;
                        }
                    }
                    case "http" -> {
                        for (String u : s.urls) {
                            Group g = http.computeIfAbsent(u, k -> new Group("HTTP", k));
                            if (g.where == null) g.where = s.where;
                            g.responses++;
                            Src p = f.srcs.get(s.parent);
                            if (p == null || !p.kind.equals("http")) g.runs++;
                            g.bodyBytes += s.bodyBytes;
                            break;
                        }
                    }
                    case "json" -> { if (s.rows >= 1000) json.add(s); }
                    case "orm" -> entities = Math.max(entities, s.entities);
                    default -> { }
                }
            }
            // SQL an ORM keeps for its mapping (insert/update/select strings of an entity persister, a sequence) did not run as a query:
            // it names the table and tells what will run for each record
            f.sql.forEach((q, w) -> { if (mapping(w)) { maps.put(q, w); sql.remove(q); } });
            f.sql.forEach((q, w) -> { if (!maps.containsKey(q)) sql.computeIfAbsent(q, k -> { Group g = new Group("SQL", k); g.where = w; return g; }); });
            f.sqlCopies.forEach((q, n) -> { Group g = sql.get(q); if (g != null && !maps.containsKey(q)) g.copies = n; });
            f.urlCopies.forEach((u, n) -> {
                Group g = http.computeIfAbsent(u, k -> { Group x = new Group("HTTP", k); x.where = f.urlWhere.get(k); return x; });
                g.copies = n;
            });
            for (Text t : f.texts) {
                Src s = t.anchor() == 0 ? null : f.srcs.get(t.anchor());
                if (s == null || !s.kind.equals("http")) texts.add(t);
            }
        }

        // which query the data most likely came from: a table named like the element class, else the only query of the thread
        List<Group> selects = sql.values().stream().filter(g -> g.text.stripLeading().regionMatches(true, 0, "select", 0, 6) || g.text.stripLeading().regionMatches(true, 0, "with", 0, 4)).toList();
        for (Row r : rows) {
            String el = r.element();
            if (el == null) continue;
            for (Group g : sql.values()) if (matches(g.text, el)) { r.sql = g.text; r.sqlSure = true; break; }
        }
        List<Row> big = rows.stream().filter(r -> significant(r, heap)).toList();
        if (selects.size() == 1 && big.size() == 1 && big.get(0).sql == null && key.startsWith("thread:")) big.get(0).sql = selects.get(0).text;

        // what happens: the code that holds the held, what it handed the held to, the table and the statement that will run per record
        Row held = null;
        int at = -1;
        for (Row r : big) {
            if (r.where == null || !r.where.startsWith(LOCAL)) continue;
            int i = frames == null ? -1 : frames.indexOf(r.where.substring(LOCAL.length()));
            if (i >= 0 && !framework(frames.get(i))) { held = r; at = i; break; }
        }
        String op = frames == null ? null : operation(frames, at >= 0 ? at : appFrame(frames));
        List<Map<String, Object>> flows = new ArrayList<>();
        List<String> story = new ArrayList<>();
        Set<String> tables = new LinkedHashSet<>();
        String opSql = null, seq = null;
        boolean seqEach = false;
        for (Map.Entry<String, String> m : maps.entrySet()) {
            String q = m.getKey(), verb = verb(q);
            String t = table(q);
            if (q.toLowerCase(Locale.ROOT).contains("nextval") || q.toLowerCase(Locale.ROOT).contains("next value for")) {
                seq = q;
                seqEach = m.getValue().endsWith("SequenceGenerator.sql");
                continue;
            }
            if (t != null && (verb.equals("INSERT") || verb.equals("UPDATE") || verb.equals("DELETE"))) tables.add(t);
            if (op != null && verb.equals(op) && opSql == null) opSql = q;
        }
        if (entities >= 1000 && tables.size() == 1) {
            String table = tables.iterator().next();
            Map<String, Object> fl = new LinkedHashMap<>();
            fl.put("table", table);
            fl.put("op", op);
            fl.put("count", entities);
            fl.put("bytes", (long) total);
            fl.put("sql", opSql);
            fl.put("how", "Hibernate oturumu");
            if (seq != null && "INSERT".equals(op)) { fl.put("sequence", seq); if (seqEach) fl.put("round_trips", entities); }
            // every statement the ORM keeps ready for this table: when it runs and how often it will run for the records held
            List<Map<String, Object>> stmts = new ArrayList<>();
            for (Map.Entry<String, String> m : maps.entrySet()) {
                String q = m.getKey(), w = m.getValue(), t = table(q);
                boolean isSeq = q.equals(seq);
                if (!isSeq && t != null && !t.equalsIgnoreCase(table)) continue;
                Map<String, Object> st = new LinkedHashMap<>();
                st.put("sql", q);
                st.put("role", role(w, q));
                st.put("field", field(w));
                // Hibernate builds the insert-generated select only when the entity has database generated columns, and runs it after every insert
                boolean generated = "INSERT".equals(op) && String.valueOf(field(w)).toLowerCase(Locale.ROOT).contains("insertgenerated");
                boolean each = op != null && (q.equals(opSql) || isSeq && seqEach && "INSERT".equals(op) || generated);
                st.put("runs", each ? entities : null);
                stmts.add(st);
            }
            stmts.sort(Comparator.comparing((Map<String, Object> s) -> s.get("runs") == null));
            fl.put("statements", stmts);
            // selects that run one by one for every record (the insert itself may go in JDBC batches)
            long single = stmts.stream().filter(s -> s.get("runs") != null && "SELECT".equals(verb(String.valueOf(s.get("sql"))))).count();
            if (single > 0) fl.put("round_trips", entities * single);
            flows.add(fl);
        } else {
            // no ORM flow to hang them on: list them as sources, marked as mapping
            for (Map.Entry<String, String> m : maps.entrySet()) {
                Group g = new Group("SQL", m.getKey());
                g.where = m.getValue();
                g.mapping = role(m.getValue(), m.getKey());
                sql.put(m.getKey(), g);
            }
        }
        for (Group g : sql.values()) {
            Row r = rows.stream().filter(x -> g.text.equals(x.sql)).findFirst().orElse(null);
            if (r == null || r.count() < 1000) continue;
            Map<String, Object> fl = new LinkedHashMap<>();
            fl.put("table", table(g.text));
            fl.put("op", verb(g.text));
            fl.put("count", r.count());
            fl.put("bytes", (long) r.bytes);
            fl.put("sql", g.text);
            fl.put("how", r.sqlSure ? "tablo adı eleman sınıfıyla eşleşti" : "thread'in yakınındaki tek sorgu");
            if (g.fetchSize > 0) fl.put("round_trips", (r.count() + g.fetchSize - 1) / g.fetchSize);
            flows.add(fl);
        }
        if (held != null) {
            String frame = frames.get(at);
            long cnt = held.count();
            final Row d0 = held;
            long twins = big.stream().filter(x -> x != d0 && d0.where.equals(x.where) && x.count() == cnt).count();
            String el = held.element() == null ? "kayıt" : simple(held.element()) + " nesnesini";
            StringBuilder s1 = new StringBuilder("`").append(method(frame)).append("` (").append(lineOf(frame)).append(") ")
                    .append(cnt >= 0 ? n(cnt) + " " : "").append(el).append(" tek bir ").append(simple(held.cls)).append("'te tutuyor (~").append(Fmt.bytes((long) held.bytes)).append(")");
            List<String> calls = callees(frames, at);
            if (!calls.isEmpty()) s1.append(" ve bu satırda listeyi `").append(methodName(calls.get(0))).append("` çağrısına vermiş durumda");
            s1.append('.');
            if (twins > 0) s1.append(" Aynı metotta aynı boyutta ").append(twins + 1).append(" ayrı liste var; biri diğerinin kopyası olabilir.");
            story.add(s1.toString());
            if (calls.size() > 1) {
                StringBuilder s2 = new StringBuilder("Çağrı yolu: ");
                for (int i = 0; i < calls.size(); i++) s2.append(i > 0 ? " → " : "").append('`').append(shortCall(calls.get(i))).append('`');
                boolean flush = calls.stream().anyMatch(c -> c.contains(".flush(") || c.contains("onFlush("));
                story.add(s2.append(flush ? ". Kayıtların tamamı tek bir Hibernate oturumuna verilip tek seferde flush ediliyor." : ".").toString());
            }
            String caller = callerOf(frames, at);
            if (caller != null) story.add("Bu metodu `" + shortCall(caller) + "` çağırıyor" + (f != null && f.step != null ? " (step `" + f.step + "`)" : "") + ".");
        }
        if (!flows.isEmpty() && "Hibernate oturumu".equals(flows.get(0).get("how"))) {
            Map<String, Object> fl = flows.get(0);
            String opText = switch (String.valueOf(fl.get("op"))) {
                case "INSERT" -> "eklenecek"; case "UPDATE" -> "güncellenecek"; case "DELETE" -> "silinecek"; case "SELECT" -> "okunan"; default -> "yönetilen";
            };
            final long ents = entities;
            long same = big.stream().filter(r -> r.count() > 0 && Math.abs(r.count() - ents) <= ents / 100).count();
            story.add("Hibernate oturumu `" + fl.get("table") + "` tablosuna " + opText + " " + n(entities) + " entity tutuyor"
                    + (same >= 2 ? "; aynı kayıtlara bellekte " + same + " ayrı yapıdan referans var (liste, oturumun entity kayıtları, id haritası…)" : "") + ".");
            if (fl.get("round_trips") != null) {
                List<String> each = new ArrayList<>();
                for (Map<String, Object> s : list(fl.get("statements")))
                    if (s.get("runs") != null && "SELECT".equals(verb(String.valueOf(s.get("sql"))))) each.add("`" + shortText(String.valueOf(s.get("sql"))) + "`");
                boolean gen = list(fl.get("statements")).stream().anyMatch(s -> s.get("runs") != null && String.valueOf(s.get("field")).toLowerCase(Locale.ROOT).contains("insertgenerated"));
                story.add("Her yeni kayıt için tek tek " + String.join(" ve ", each) + " çalışıyor: ~" + n((Long) fl.get("round_trips")) + " ayrı veritabanı gidişi."
                        + (fl.get("sequence") != null ? " Sequence için pooled optimizer / allocationSize kullanılabilir." : "")
                        + (gen ? " Insert'ten sonraki SELECT, veritabanında üretilen sütunlar (@Generated, trigger) yüzünden çalışıyor; bu sütunlar gerekmiyorsa kaldırılabilir." : ""));
            }
            story.add("Öneri: kayıtları parça parça (ör. 1.000'erlik) işleyin ve her parçadan sonra `flush()` + `clear()` yapın; ya da `StatelessSession` / JDBC batch kullanın. Böylece bellekte hep yalnızca bir parça kalır.");
        } else if (held != null && held.sql == null) {
            story.add("Listeyi dolduran kod artık stack'te değil: dolum bu satırdan önce bitmiş ve verinin okunduğu sorgu ya da dosya bellekte kalmamış.");
        }

        List<String> find = new ArrayList<>();
        // the story already tells about the data the thread holds; the findings keep what it does not
        if (story.isEmpty()) for (Row r : big) find.add(rowFinding(r, key, sql.get(r.sql)));
        for (Group g : sql.values()) {
            String q = shortText(g.text);
            if (g.runs >= 2 || g.copies >= 3)
                find.add("Aynı sorgu bellekte " + n(g.inMemory()) + " kez görünüyor (" + parts(g) + "): `" + q + "` bir döngü içinde tekrar tekrar çalıştırılıyor (N+1) ya da statement/result set'ler kapatılmıyor olabilir.");
            if (g.fetchSize == 0 && g.rows >= 10_000)
                find.add("`" + q + "` için fetchSize ayarlı değil; sürücü sonucun tamamını (" + n(g.rows) + " satır) belleğe almış.");
            else if (g.rows >= 100_000)
                find.add("`" + q + "` sonucunda " + n(g.rows) + " satır result set içinde bekliyor.");
        }
        for (Group g : http.values()) {
            if (g.runs >= 2 || g.copies >= 3)
                find.add("Aynı adres bellekte " + n(g.inMemory()) + " kez görünüyor (" + parts(g) + "): " + g.text + " servisi döngü içinde tekrar tekrar çağrılıyor olabilir."
                        + (g.bodyBytes > 0 ? " Yanıt gövdeleri toplam ~" + Fmt.bytes(g.bodyBytes) + "." : ""));
            else if (g.bodyBytes >= 10L << 20)
                find.add(g.text + " yanıtı tek parça olarak tutuluyor (~" + Fmt.bytes(g.bodyBytes) + "); akış halinde okunmalı.");
        }
        for (Src s : json) if (s.rows >= 100_000)
            find.add(where(s.where) + ": " + n(s.rows) + " elemanlı JSON ağacı (" + simple(s.cls) + ") tek seferde belleğe alınmış; büyük yanıtlar akış halinde (JsonParser) okunmalı.");
        for (Text t : texts) if (t.bytes() >= 10L << 20)
            find.add(where(t.where()) + ": ~" + Fmt.bytes(t.bytes()) + " büyüklüğünde tek bir " + t.kind() + " metni bellekte.");
        if (entities >= 10_000 && story.isEmpty())
            find.add("Hibernate/JPA oturumunda " + n(entities) + " entity yönetiliyor: toplu işlemde düzenli flush()/clear() yapılmıyor ya da StatelessSession kullanılmamış.");
        Map<String, Long> batch = f == null ? null : f.batch;
        if (batch != null) {
            long read = batch.getOrDefault("readCount", -1L), write = batch.getOrDefault("writeCount", -1L), commit = batch.getOrDefault("commitCount", -1L);
            if (read >= 10_000 && (commit == 0 || write == 0))
                find.add("Step " + n(read) + " kayıt okudu, " + n(Math.max(write, 0)) + " yazdı, " + n(Math.max(commit, 0)) + " commit etti: hiçbir chunk tamamlanmamış. Reader veriyi tek seferde yüklüyor ya da chunk boyutu (commit-interval) çok büyük.");
            else if (read >= 10_000 && commit > 0 && read / commit >= 100_000)
                find.add("Step ortalama " + n(read / commit) + " kayıtlık chunk'larla çalışıyor (" + n(read) + " okuma, " + n(commit) + " commit); chunk boyutu bellek için büyük olabilir.");
        }

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("story", story);
        m.put("flows", flows);
        m.put("findings", find);
        List<Map<String, Object>> data = new ArrayList<>();
        for (Row r : rows) {
            if (data.size() >= 6 || r.bytes < Math.min(heap * 0.001, 1 << 20) && r.count() < 10_000) continue;
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("where", r.where);
            d.put("collection", r.cls);
            d.put("element", r.element());
            d.put("count", r.count() >= 0 ? r.count() : null);
            d.put("lists", r.outerCls == null ? null : r.outerSize);
            d.put("lists_class", r.outerCls);
            d.put("bytes", (long) r.bytes);
            d.put("per_element", r.count() > 0 ? (long) (r.bytes / r.count()) : null);
            d.put("sql", r.sql);
            d.put("sql_sure", r.sqlSure);
            data.add(d);
        }
        m.put("data", data);
        List<Map<String, Object>> src = new ArrayList<>();
        for (Group g : sql.values()) src.add(group(g, rows));
        for (Group g : http.values()) src.add(group(g, rows));
        for (Src s : json) {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("kind", "JSON");
            d.put("text", simple(s.cls) + " · " + n(s.rows) + " eleman");
            d.put("where", s.where);
            src.add(d);
        }
        for (Text t : texts) {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("kind", t.kind());
            d.put("text", Fmt.bytes(t.bytes()) + " metin");
            d.put("where", t.where());
            d.put("bytes", t.bytes());
            src.add(d);
        }
        m.put("sources", src.size() > 12 ? src.subList(0, 12) : src);
        m.put("batch", batch);
        m.put("orm_entities", entities >= 0 ? entities : null);
        return m;
    }

    private Map<String, Object> group(Group g, List<Row> rows) {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("kind", g.kind);
        d.put("text", g.text);
        d.put("where", g.where);
        if (g.mapping != null) d.put("mapping", g.mapping);
        d.put("statements", g.statements);
        d.put("result_sets", g.resultSets);
        d.put("queries", g.queries);
        d.put("responses", g.responses);
        d.put("copies", g.copies);
        d.put("in_memory", g.inMemory());
        d.put("fetch_size", g.fetchSize >= 0 ? g.fetchSize : null);
        d.put("rows", g.rows >= 0 ? g.rows : null);
        d.put("body_bytes", g.bodyBytes > 0 ? g.bodyBytes : null);
        Row r = rows.stream().filter(x -> g.text.equals(x.sql)).findFirst().orElse(null);
        if (r != null) {
            d.put("data_rows", r.count() >= 0 ? r.count() : null);
            d.put("data_bytes", (long) r.bytes);
            if (g.fetchSize > 0 && r.count() > 0) d.put("round_trips", (r.count() + g.fetchSize - 1) / g.fetchSize);
        }
        return d;
    }

    private String rowFinding(Row r, String key, Group g) {
        StringBuilder b = new StringBuilder();
        String el = r.element() == null ? "eleman" : simple(r.element());
        long count = r.count();
        b.append(where(r.where)).append(": ");
        if (r.outerCls != null && r.outerSize > 1) {
            b.append(simple(r.outerCls)).append(" içinde ").append(n(r.outerSize)).append(" ayrı ").append(simple(r.cls))
                    .append(count >= 0 ? " (toplam ~" + n(count) + " " + el + ")" : "").append(", ~").append(Fmt.bytes((long) r.bytes)).append(". ")
                    .append("Aynı sorgu ya da servis çağrısı döngü içinde ").append(n(r.outerSize)).append(" kez çalıştırılıp sonuçları biriktiriliyor olabilir; beklenen çağrı sayısıyla karşılaştırın.");
        } else {
            b.append(simple(r.cls)).append(count >= 0 ? " içinde " + n(count) + " " + el : " içinde " + el + " nesneleri").append(", ~").append(Fmt.bytes((long) r.bytes));
            if (count > 0) b.append(" (eleman başı ~").append(Fmt.bytes((long) (r.bytes / count))).append(")");
            b.append('.');
        }
        if (r.sql != null) {
            b.append(r.sqlSure ? " Veri büyük olasılıkla şu sorgudan geliyor: `" : " Thread'in yakınındaki tek sorgu: `").append(shortText(r.sql)).append("`.");
            if (r.outerCls == null) b.append(" Sorgunun döndürdüğü").append(count >= 0 ? " ~" + n(count) : "").append(" satırın tamamı aynı anda bellekte; sonuç sayfalanarak ya da akış halinde (cursor + fetchSize, chunk) işlenmeli.");
            if (g != null && g.fetchSize > 0 && count > 0) b.append(" fetchSize=").append(g.fetchSize).append(" ile bu satırlar için ~").append(n((count + g.fetchSize - 1) / g.fetchSize)).append(" kez veritabanına gidilmiş.");
        } else if (key.startsWith("static:") && r.outerCls == null) {
            b.append(" Statik alanda büyüyen bir yapı: boyut sınırı ya da süre aşımı olmayan bir önbellek olabilir.");
        }
        return b.toString();
    }

    // ---------------------------------------------------------------- collections on the chains

    private List<Row> rows(List<Target> items) {
        Map<Long, Row> rows = new LinkedHashMap<>();
        for (Target t : items) {
            int ci = inner(t, 0);
            if (ci < 0) continue;
            int oi = inner(t, ci + 1);
            Link in = t.links.get(ci);
            long k = oi >= 0 ? t.links.get(oi).id : in.id;
            Row r = rows.get(k);
            if (r == null) {
                r = new Row();
                r.key = k;
                r.cls = e.name(in.classKey);
                r.size = a.collSize.get(in.id) == null ? -1 : a.collSize.get(in.id);
                if (oi >= 0) {
                    r.outerCls = e.name(t.links.get(oi).classKey);
                    Long os = a.collSize.get(t.links.get(oi).id);
                    r.outerSize = os == null ? -1 : os;
                }
                r.where = whereOf(t, oi >= 0 ? oi : ci);
                rows.put(k, r);
            }
            if (oi >= 0 && r.innerSeen.add(in.id)) { Long s = a.collSize.get(in.id); if (s != null) r.innerSizes.add(s); }
            r.bytes += a.value(t);
        }
        // the element class, from every chain that runs through the collection, those covered by a larger object included
        for (Target t : a.targets.values()) {
            for (int i = 0; i < t.links.size(); i++) {
                Link l = t.links.get(i);
                Row r = rows.get(l.id);
                if (r == null) continue;
                int ci = r.outerCls == null ? i : inner(t, 0);
                if (ci < 0 || ci > i) continue;
                int j = element(t, ci);
                if (j < -1) break;
                String el = j >= 0 ? e.name(t.links.get(j).classKey) : e.name(t.classKey);
                // a map's keys say less about what fills it than its values
                boolean key = j + 1 < t.links.size() && "key".equals(t.links.get(j + 1).via);
                r.elems.merge(el, key ? 1 : 3, Integer::sum);
                break;
            }
        }
        List<Row> out = new ArrayList<>(rows.values());
        out.sort((x, y) -> Double.compare(y.bytes, x.bytes));
        return out;
    }

    private int inner(Target t, int from) {
        for (int i = from; i < t.links.size(); i++) {
            Link l = t.links.get(i);
            if (l.id != 0 && a.isCollection(l.classKey)) return i;
        }
        return -1;
    }

    /** Index of the first object below the collection that is not part of the collection itself (its array, its nodes): -1 for the target, -2 for none. */
    private int element(Target t, int ci) {
        for (int j = ci - 1; j >= -1; j--) {
            String n = j >= 0 ? e.name(t.links.get(j).classKey) : e.name(t.classKey);
            if (!internal(n)) return j;
        }
        return -2;
    }

    private static final Pattern PRIMITIVE_ARRAY = Pattern.compile("(boolean|char|byte|short|int|long|float|double)(\\[\\])+");

    /** Part of a collection's own structure: its object array or its nodes. A primitive array is data. */
    static boolean internal(String n) {
        return n.endsWith("[]") && !PRIMITIVE_ARRAY.matcher(n).matches() || n.startsWith("java.util.") && n.contains("$");
    }

    private String whereOf(Target t, int ci) {
        for (int j = ci + 1; j < t.links.size(); j++) {
            Link l = t.links.get(j);
            String n = e.name(l.classKey);
            if (!internal(n)) return simple(n) + "." + l.via;
        }
        return t.root != null ? t.root : "Kök";
    }

    private static boolean significant(Row r, long heap) {
        return r.bytes >= Math.max(heap * 0.01, 1 << 20) || r.count() >= 100_000;
    }

    // ---------------------------------------------------------------- sources

    /** A statement and the result set above or below it share their SQL; a response and its body their URL. */
    private static void propagate(Facts f) {
        for (int round = 0; round < 2; round++) {
            for (Src s : f.srcs.values()) {
                Src p = f.srcs.get(s.parent);
                if (p == null) continue;
                if (s.sql.isEmpty()) s.sql.addAll(p.sql); else if (p.sql.isEmpty()) p.sql.addAll(s.sql);
                if (s.urls.isEmpty()) s.urls.addAll(p.urls); else if (p.urls.isEmpty()) p.urls.addAll(s.urls);
                if (s.fetchSize < 0) s.fetchSize = p.fetchSize; else if (p.fetchSize < 0) p.fetchSize = s.fetchSize;
            }
        }
    }

    private static final Pattern TABLE = Pattern.compile("(?i)\\b(?:from|join|into|update)\\s+([A-Za-z0-9_$.\"`\\[\\]]+)");

    /** The SQL reads a table named like the class: INVOICE, T_INVOICE or INVOICES for Invoice. */
    static boolean matches(String sql, String elementClass) {
        String c = simple(elementClass).toLowerCase(Locale.ROOT).replace("entity", "");
        if (c.length() < 3) return false;
        Matcher m = TABLE.matcher(sql);
        while (m.find()) {
            String t = m.group(1).replaceAll("[\"`\\[\\]]", "");
            t = t.substring(t.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT).replace("_", "");
            if (t.equals(c) || t.equals(c + "s") || t.equals(c + "es") || c.length() >= 4 && (t.endsWith(c) || t.startsWith(c))) return true;
        }
        return false;
    }

    private static String parts(Group g) {
        List<String> p = new ArrayList<>();
        if (g.statements > 0) p.add(g.statements + " statement");
        if (g.resultSets > 0) p.add(g.resultSets + " result set");
        if (g.queries > 0) p.add(g.queries + " sorgu nesnesi");
        if (g.responses > 0) p.add(g.responses + " yanıt");
        if (g.copies > 0) p.add(g.copies + " ayrı metin");
        return String.join(", ", p);
    }

    static String simple(String cn) {
        if (cn == null) return "?";
        String s = cn.substring(cn.lastIndexOf('.') + 1);
        int d = s.lastIndexOf('$');
        return d >= 0 && d + 1 < s.length() && !Character.isDigit(s.charAt(d + 1)) ? s.substring(d + 1) : s;
    }

    private static String where(String w) { return w == null ? "?" : w; }

    private static String shortText(String s) {
        String t = s.replaceAll("\\s+", " ").strip();
        return t.length() > 90 ? t.substring(0, 87) + "…" : t;
    }

    private static String n(long v) { return Fmt.count(v); }

    // ---------------------------------------------------------------- the thread's stack

    static final String LOCAL = "Yerel değişken: ";
    private static final Pattern MAPPING = Pattern.compile("(Persister|Generator|Loader|Optimizer)\\.\\w*(sql|Sql|SQL)\\w*(\\[\\])?\\s*$");
    private static final String[] FRAMEWORK = {"java.", "javax.", "jakarta.", "jdk.", "sun.", "com.sun.", "org.hibernate.", "org.springframework.", "org.apache.",
            "oracle.jdbc.", "com.zaxxer.", "org.postgresql.", "com.mysql.", "com.fasterxml.", "net.sf.ehcache.", "org.aspectj.", "io.netty.", "org.eclipse.", "com.ibm."};

    /** SQL an ORM keeps for its mapping, not a query that ran. */
    static boolean mapping(String where) { return where != null && MAPPING.matcher(where).find(); }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Object o) { return o instanceof List<?> l ? (List<Map<String, Object>>) l : List.of(); }

    /** The persister / generator field that keeps a mapping statement, e.g. {@code sqlInsertStrings}. */
    static String field(String where) {
        if (where == null) return null;
        String w = where.strip();
        int i = Math.max(w.lastIndexOf('·'), w.lastIndexOf(' '));
        return w.substring(i + 1).replace("[]", "");
    }

    /** When the ORM runs a mapping statement, in words. */
    static String role(String where, String sql) {
        String f = field(where), s = f == null ? "" : f.substring(f.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT);
        String l = sql.toLowerCase(Locale.ROOT);
        if (l.contains("nextval") || l.contains("next value for")) return "Her yeni kayıt için id (sequence)";
        if (s.contains("insertgenerated")) return "Insert'ten sonra veritabanının ürettiği değerleri okur";
        if (s.contains("insert")) return "Her yeni kayıt için ekleme";
        if (s.contains("update")) return "Değişen her kayıt için güncelleme";
        if (s.contains("delete")) return "Silinen her kayıt için";
        if (s.contains("snapshot")) return "Kaydın veritabanındaki halini okur (değişiklik/kopya kontrolü)";
        if (s.contains("version")) return "Sürüm (optimistic lock) kontrolü";
        if (s.contains("lock")) return "Kaydı kilitlemek için";
        if (f != null && f.contains("Loader")) return "Kayıt ya da koleksiyon yüklenirken";
        return switch (verb(sql)) {
            case "SELECT" -> "Kayıt okunurken"; case "INSERT" -> "Ekleme"; case "UPDATE" -> "Güncelleme"; case "DELETE" -> "Silme"; default -> "Hibernate eşlemesi";
        };
    }

    static boolean framework(String frame) {
        if (frame.contains("$Proxy") || frame.contains("$$")) return true;
        for (String p : FRAMEWORK) if (frame.startsWith(p)) return true;
        return false;
    }

    private static int appFrame(List<String> frames) {
        for (int i = 0; i < frames.size(); i++) if (!framework(frames.get(i))) return i;
        return -1;
    }

    /** INSERT, UPDATE, DELETE or SELECT, from the names of the methods the frame called; null when they do not tell. */
    static String operation(List<String> frames, int from) {
        if (from <= 0) return null;
        for (int i = from - 1; i >= 0; i--) {
            String m = methodName(frames.get(i)).toLowerCase(Locale.ROOT);
            if (m.matches("(create|save|persist|insert|add).*")) return "INSERT";
            if (m.matches("(update|merge|saveorupdate).*")) return "UPDATE";
            if (m.matches("(delete|remove).*")) return "DELETE";
            if (m.matches("(list|find|load|query|select|scroll|iterate|read|fetch|get(result|all)).*")) return "SELECT";
        }
        return null;
    }

    /** The calls the frame made, from the nearest on, up to and including the first framework method that is not a proxy. */
    private static List<String> callees(List<String> frames, int at) {
        List<String> out = new ArrayList<>();
        for (int i = at - 1; i >= 0 && out.size() < 8; i--) {
            String fr = frames.get(i);
            if (fr.startsWith("jdk.internal.reflect") || fr.startsWith("sun.reflect") || fr.startsWith("java.lang.reflect")) continue;
            out.add(fr);
            if (framework(fr) && !fr.contains("$Proxy") && !fr.contains("$$")) break;
        }
        return out;
    }

    private static String callerOf(List<String> frames, int at) {
        for (int i = at + 1; i < frames.size(); i++) if (!frames.get(i).contains("$Proxy") && !frames.get(i).contains("$$")) return framework(frames.get(i)) ? null : frames.get(i);
        return null;
    }

    /** pkg.Class.method(File.java:12) -> Class.method */
    static String method(String frame) {
        String f = frame.contains("(") ? frame.substring(0, frame.indexOf('(')) : frame;
        int m = f.lastIndexOf('.');
        String cls = m > 0 ? f.substring(0, m) : f;
        return simple(cls) + (m > 0 ? f.substring(m) : "");
    }

    static String methodName(String frame) {
        String f = frame.contains("(") ? frame.substring(0, frame.indexOf('(')) : frame;
        return f.substring(f.lastIndexOf('.') + 1);
    }

    /** File.java:12, or the frame when it has none. */
    static String lineOf(String frame) {
        int a = frame.indexOf('('), b = frame.lastIndexOf(')');
        return a >= 0 && b > a ? frame.substring(a + 1, b) : frame;
    }

    /** Class.method:12 */
    static String shortCall(String frame) {
        String l = lineOf(frame);
        int c = l.lastIndexOf(':');
        return method(frame) + (c >= 0 ? ":" + l.substring(c + 1) : "");
    }

    private static String verb(String q) {
        String t = q.stripLeading();
        int sp = t.indexOf(' ');
        return (sp > 0 ? t.substring(0, sp) : t).toUpperCase(Locale.ROOT);
    }

    /** The first table a statement names. */
    static String table(String q) {
        Matcher m = TABLE.matcher(q);
        return m.find() ? m.group(1).replaceAll("[\"`\\[\\]]", "") : null;
    }
}
