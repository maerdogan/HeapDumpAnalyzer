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
        String where;
        int statements, resultSets, queries, responses, copies, runs;
        long fetchSize = -1, rows = -1, bodyBytes;
        Group(String kind, String text) { this.kind = kind; this.text = text; }
        /** How many times the query or call is still in memory: separate statements/responses (a proxy and its delegate count once), or copies of its text. */
        int inMemory() { return Math.max(runs, copies); }
    }

    Map<String, Object> build(String key, List<Target> items, Facts f) {
        long heap = e.heapBytes;
        List<Row> rows = rows(items);
        Map<String, Group> sql = new LinkedHashMap<>(), http = new LinkedHashMap<>();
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
            f.sql.forEach((q, w) -> sql.computeIfAbsent(q, k -> { Group g = new Group("SQL", k); g.where = w; return g; }));
            f.sqlCopies.forEach((q, n) -> { Group g = sql.get(q); if (g != null) g.copies = n; });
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

        List<String> find = new ArrayList<>();
        for (Row r : big) find.add(rowFinding(r, key, sql.get(r.sql)));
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
        if (entities >= 10_000)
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
    private static boolean internal(String n) {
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
}
