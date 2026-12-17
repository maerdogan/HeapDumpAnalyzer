package io.heapanalyzer;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * AI analysis with opencode: the model reads the figures and findings of one analysis (never the dump) and answers; the answer is kept
 * next to the analysis. The opencode configuration and the default model are kept in ai.json next to settings.properties, readable only
 * by the Tomcat user, since the configuration may hold keys. Every run gets that configuration through OPENCODE_CONFIG_CONTENT.
 */
final class Ai {
    private Ai() {}

    private static final Pattern MODEL = Pattern.compile("[\\w.\\-]+/\\S+");
    private static final Pattern ANSI = Pattern.compile("\u001b\\[[0-9;?]*[A-Za-z]");
    private static final int TIMEOUT_S = 20, ANSWER_S = 600;
    /** Up to this length the question is written on the page; a longer one opens in a window. */
    static final int SHORT_PROMPT = 1500;

    // ---------------------------------------------------------------- settings

    static Path file() { return Settings.file().resolveSibling("ai.json"); }

    @SuppressWarnings("unchecked")
    static Map<String, Object> config() {
        try {
            Object v = Json.parse(Files.readString(file(), StandardCharsets.UTF_8));
            if (v instanceof Map<?, ?> m && m.get("config") instanceof Map<?, ?> c) return new LinkedHashMap<>((Map<String, Object>) c);
        } catch (IOException | RuntimeException e) { /* missing or broken: as if empty */ }
        return new LinkedHashMap<>(Map.of("$schema", "https://opencode.ai/config.json"));
    }

    static String configText() { return Json.write(config()); }

    private static final Pattern PASSED = Pattern.compile(
            "PATH|HOME|USER|LOGNAME|SHELL|LANG|LC_\\w+|TZ|TERM|TMPDIR|XDG_\\w+|OPENCODE_\\w+|\\w+_API_KEY|\\w+_BASE_URL|\\w+_API_BASE"
            + "|ANTHROPIC_\\w+|OPENAI_\\w+|AZURE_\\w+|AWS_\\w+|GOOGLE_\\w+|GEMINI_\\w+|VERTEX_\\w+|OLLAMA_\\w+|(?i:https?_proxy|no_proxy)|SSL_CERT_\\w+|NODE_EXTRA_CA_CERTS");

    /** The environment variables opencode keeps: what it needs to run and to reach a model provider, nothing of the server's own settings (passwords, keys). */
    static boolean passedOn(String name) { return PASSED.matcher(name).matches(); }

    private static final List<String> LOCKED_TOOLS = List.of("bash", "edit", "write", "patch", "read", "glob", "grep", "list", "webfetch", "websearch", "task", "todowrite", "todoread", "codesearch", "lsp");

    /** The configuration with every tool switched off and denied (opencode only answers): text inside a capture or a dump cannot make it act. These keys win over the admin's. */
    @SuppressWarnings("unchecked")
    static String lockedConfig(String config) {
        Map<String, Object> c;
        try { c = Json.parse(config) instanceof Map<?, ?> m ? new LinkedHashMap<>((Map<String, Object>) m) : new LinkedHashMap<>(); }
        catch (RuntimeException e) { c = new LinkedHashMap<>(); }
        Map<String, Object> tools = new LinkedHashMap<>();
        for (String t : LOCKED_TOOLS) tools.put(t, false);
        c.put("tools", tools);
        c.put("permission", new LinkedHashMap<>(Map.of("edit", "deny", "bash", "deny", "webfetch", "deny")));
        c.remove("mcp");
        for (String section : List.of("agent", "mode")) {
            if (!(c.get(section) instanceof Map<?, ?> all)) continue;
            Map<String, Object> clean = new LinkedHashMap<>();
            all.forEach((name, v) -> {
                if (!(v instanceof Map<?, ?> a)) return;
                Map<String, Object> x = new LinkedHashMap<>((Map<String, Object>) a);
                x.remove("tools"); x.remove("permission"); x.remove("mcp");
                clean.put(String.valueOf(name), x);
            });
            c.put(section, clean);
        }
        c.put("share", "disabled");
        c.put("autoupdate", false);
        return Json.write(c);
    }


    static String model() { return config().get("model") instanceof String s ? s : ""; }

    /** Problem with new settings as a Turkish UI text, or null. */
    static String problem(String text, String model) {
        Object v;
        try { v = Json.parse(text == null || text.isBlank() ? "{}" : text); } catch (RuntimeException e) { return "Yapılandırma geçerli bir JSON değil."; }
        if (!(v instanceof Map<?, ?> m)) return "Yapılandırma bir JSON nesnesi olmalı, örneğin {\"model\": \"saglayici/model\"}.";
        String effective = model != null && !model.isBlank() ? model.strip() : m.get("model") instanceof String s ? s : "";
        if (!effective.isEmpty() && !MODEL.matcher(effective).matches()) return "Model saglayici/model biçiminde olmalı.";
        // opencode reads -m as <provider-id>/<model-id>; when the configuration defines providers, the prefix must be one of them
        if (!effective.isEmpty() && m.get("provider") instanceof Map<?, ?> providers && !providers.containsKey(effective.substring(0, effective.indexOf('/'))))
            return "Model, bu yapılandırmada tanımlı bir sağlayıcı ile başlamalı: " + String.join(", ", providers.keySet().stream().map(String::valueOf).toList()) + ".";
        return null;
    }

    @SuppressWarnings("unchecked")
    static void save(String text, String model) throws IOException {
        Map<String, Object> config = new LinkedHashMap<>((Map<String, Object>) Json.parse(text == null || text.isBlank() ? "{}" : text));
        if (model != null && !model.isBlank()) config.put("model", model.strip());
        Path p = file();
        Files.createDirectories(p.getParent());
        Path tmp = p.resolveSibling(".ai.json.tmp");
        Files.deleteIfExists(tmp);
        try {
            Files.createFile(tmp, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
            Files.createFile(tmp);
        }
        Files.writeString(tmp, Json.write(Map.of("config", config)), StandardCharsets.UTF_8);
        Files.move(tmp, p, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    // ---------------------------------------------------------------- the opencode program

    /** HEAP_ANALYZER_OPENCODE, else PATH, else ~/.local/bin. Null when missing. */
    static String binary() {
        List<String> candidates = new ArrayList<>();
        String set = Settings.get("HEAP_ANALYZER_OPENCODE", null);
        if (set != null) candidates.add(set);
        String path = System.getenv("PATH");
        if (path != null) for (String d : path.split(File.pathSeparator)) if (!d.isEmpty()) candidates.add(d + "/opencode");
        candidates.add(System.getProperty("user.home") + "/.local/bin/opencode");
        for (String c : candidates) {
            try { if (Files.isRegularFile(Path.of(c)) && Files.isExecutable(Path.of(c))) return c; } catch (InvalidPathException ignored) { }
        }
        return null;
    }

    /** opencode's version and models change rarely and cost a few seconds each, so they are kept for a minute. */
    private static volatile String versionCache;
    private static volatile Map<String, List<String>> modelsCache;
    private static volatile long cachedAt;
    private static volatile String cachedFor = "";

    private static void refresh() {
        String key = binary() + "\n" + configText();
        if (System.currentTimeMillis() - cachedAt < 60_000 && key.equals(cachedFor)) return;
        String v = run(null, TIMEOUT_S, "--version").out.strip();
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (String line : run(null, TIMEOUT_S, "models").out.split("\n")) {
            String n = line.strip();
            if (MODEL.matcher(n).matches()) out.computeIfAbsent(n.substring(0, n.indexOf('/')), k -> new ArrayList<>()).add(n);
        }
        versionCache = v.isEmpty() ? null : v;
        modelsCache = out;
        cachedFor = key;
        cachedAt = System.currentTimeMillis();
    }

    static void forget() { cachedAt = 0; }

    static String version() { refresh(); return versionCache; }

    /** provider/model names opencode can use now, grouped by provider. */
    static Map<String, List<String>> models() { refresh(); return modelsCache; }

    private record Out(String out, String err) {}

    /** Runs opencode with the saved configuration; a run with an id can be stopped with stop(id). */
    private static Out run(String id, int timeoutS, String... args) {
        String exe = binary();
        if (exe == null) return new Out("", "");
        List<String> cmd = new ArrayList<>(List.of(exe));
        cmd.addAll(List.of(args));
        Path errFile = null;
        try {
            Path work = Jobs.data().resolve("ai");
            Files.createDirectories(work);
            errFile = Files.createTempFile(work, "err-", ".txt");
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectError(errFile.toFile());
            // opencode waits for the end of its input when that is an open pipe, so it gets none
            pb.redirectInput(ProcessBuilder.Redirect.from(new File("/dev/null")));
            pb.environment().keySet().removeIf(k -> !passedOn(k));
            pb.environment().put("OPENCODE_CONFIG_CONTENT", lockedConfig(configText()));
            pb.directory(work.toFile());
            Process p = pb.start();
            if (id != null) PROCS.put(id, p);
            // the output is read on its own thread, so the time limit holds even when the program stays silent
            CompletableFuture<byte[]> reader = CompletableFuture.supplyAsync(() -> {
                try { return p.getInputStream().readAllBytes(); } catch (IOException e) { return new byte[0]; }
            });
            if (!p.waitFor(timeoutS, TimeUnit.SECONDS)) { p.destroyForcibly(); return new Out("", "opencode " + timeoutS + " saniyede yanıt vermedi."); }
            byte[] out = reader.get(5, TimeUnit.SECONDS);
            String err = ANSI.matcher(Files.readString(errFile, StandardCharsets.UTF_8)).replaceAll("").strip();
            if (err.length() > 2000) err = err.substring(err.length() - 2000);
            return new Out(ANSI.matcher(new String(out, StandardCharsets.UTF_8)).replaceAll(""), err);
        } catch (IOException | ExecutionException | TimeoutException e) {
            return new Out("", String.valueOf(e.getMessage()));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Out("", "");
        } finally {
            if (id != null) PROCS.remove(id);
            if (errFile != null) try { Files.deleteIfExists(errFile); } catch (IOException ignored) { }
        }
    }

    // ---------------------------------------------------------------- the opinion on one analysis

    private static final Map<String, String> RUNNING = new ConcurrentHashMap<>();
    private static final Map<String, Process> PROCS = new ConcurrentHashMap<>();
    private static final Set<String> STOPPED = ConcurrentHashMap.newKeySet();
    private static final Map<String, String> FAILED = new ConcurrentHashMap<>(), FAILED_DETAIL = new ConcurrentHashMap<>();

    static boolean running(String id) { return RUNNING.containsKey(id); }
    static String runningModel(String id) { return RUNNING.get(id); }
    static String failure(String id) { return FAILED.get(id); }
    static String failureDetail(String id) { return FAILED_DETAIL.get(id); }

    private static Path opinionFile(String id) { return Jobs.dir(id).resolve("ai-opinion.json"); }

    /** model, created (epoch ms), text, prompt and the follow-ups; null when the AI has not been asked. */
    static Map<String, Object> opinion(String id) { return Jobs.json(opinionFile(id)); }

    static boolean stop(String id) {
        if (!RUNNING.containsKey(id)) return false;
        STOPPED.add(id);
        Process p = PROCS.get(id);
        if (p != null) p.destroyForcibly();
        return true;
    }

    /** Starts asking the model in the background. Returns a Turkish UI text when it cannot start, else null. */
    static String start(String id, String chosen, boolean privacy) {
        Map<String, Object> r = Jobs.json(Jobs.dir(id).resolve("result.json"));
        if (r == null || Boolean.TRUE.equals(r.get("partial"))) return "Analiz bitmeden AI'a sorulamaz.";
        return launch(id, prompt(r, privacy), chosen, null);
    }

    /** A follow-up in the same conversation: the first question and answer and the earlier follow-ups go along as text. */
    static String followUp(String id, String question, String chosen, boolean privacy) {
        Map<String, Object> op = opinion(id);
        if (op == null || !(op.get("prompt") instanceof String base) || base.isEmpty()) return "Önce AI analizini isteyin.";
        String q = question == null ? "" : question.strip();
        if (q.isEmpty()) return "Sorunuzu yazın.";
        if (q.length() > 2000) q = q.substring(0, 2000);
        if (privacy) q = redact(q);
        StringBuilder sb = new StringBuilder(base).append("\n\nYOUR ANSWER SO FAR:\n").append(op.get("text"));
        if (op.get("followups") instanceof List<?> l)
            for (Object o : l) if (o instanceof Map<?, ?> m) sb.append("\n\nFOLLOW-UP QUESTION:\n").append(m.get("question")).append("\n\nYOUR ANSWER:\n").append(m.get("answer"));
        sb.append("\n\nNEW FOLLOW-UP QUESTION:\n").append(q)
          .append("\n\nAnswer the new question using the analysis above, in the language of the question. Be concrete and short. Do not use tools or read files.");
        return launch(id, sb.toString(), chosen, q);
    }

    private static String launch(String id, String prompt, String chosen, String question) {
        if (binary() == null) return "opencode bu sunucuda kurulu değil. Kurmak için: npm install -g opencode-ai";
        String def = model();
        String model = chosen != null && MODEL.matcher(chosen.strip()).matches() ? chosen.strip() : def;
        if (model.isEmpty()) return "Önce Uygulama Ayarları, AI bölümünden bir model seçin.";
        if (!model.equals(def) && models().values().stream().noneMatch(l -> l.contains(model))) return "Bu model listede yok. Listelenen modellerden birini seçin.";
        if (RUNNING.putIfAbsent(id, model) != null) return null;
        FAILED.remove(id);
        FAILED_DETAIL.remove(id);
        STOPPED.remove(id);
        Thread t = new Thread(() -> {
            try {
                Out o = run(id, ANSWER_S, "run", "-m", model, prompt);
                String text = o.out.replaceFirst("^\\s*> [^\\n]*\\n", "").strip();
                if (STOPPED.remove(id)) { FAILED.put(id, "AI analizi durduruldu."); return; }
                if (text.isEmpty()) {
                    // opencode writes its own error to stderr; "no answer" alone hides the cause
                    if (!o.err.isEmpty()) FAILED_DETAIL.put(id, o.err);
                    FAILED.put(id, "Model yanıt vermedi.");
                    return;
                }
                Map<String, Object> out;
                if (question == null) {
                    out = new LinkedHashMap<>();
                    out.put("model", model);
                    out.put("created", System.currentTimeMillis());
                    out.put("text", text);
                    out.put("prompt", prompt);
                } else {
                    Map<String, Object> op = opinion(id);
                    if (op == null) { FAILED.put(id, "Model yanıt vermedi."); return; }
                    out = new LinkedHashMap<>(op);
                    List<Object> fu = new ArrayList<>(out.get("followups") instanceof List<?> l ? l : List.of());
                    Map<String, Object> f = new LinkedHashMap<>();
                    f.put("question", question);
                    f.put("answer", text);
                    f.put("model", model);
                    f.put("created", System.currentTimeMillis());
                    fu.add(f);
                    out.put("followups", fu);
                }
                Path p = opinionFile(id), tmp = p.resolveSibling(".ai-opinion.json.tmp");
                Files.writeString(tmp, Json.write(out), StandardCharsets.UTF_8);
                Files.move(tmp, p, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException | RuntimeException e) {
                FAILED.put(id, STOPPED.remove(id) ? "AI analizi durduruldu." : "Model yanıt vermedi.");
            } finally {
                RUNNING.remove(id);
            }
        }, "heap-ai");
        t.setDaemon(true);
        t.start();
        return null;
    }

    // ---------------------------------------------------------------- what the model is told

    /** The facts of the analysis as JSON: summary, the biggest holders with their causes, the big classes and objects. Never the dump. */
    static String prompt(Map<String, Object> r, boolean privacy) {
        Map<String, Object> facts = new LinkedHashMap<>();
        Map<String, Object> s = map(r.get("summary"));
        Map<String, Object> sum = new LinkedHashMap<>();
        for (String k : new String[] {"dump_time", "objects", "heap_bytes", "classes", "threads", "gc_roots", "attributed_bytes"}) if (s.get(k) != null) sum.put(k, s.get(k));
        facts.put("summary", sum);

        List<Object> holders = new ArrayList<>();
        for (Map<String, Object> h : first(list(r.get("holders")), 5)) {
            Map<String, Object> o = new LinkedHashMap<>();
            for (String k : new String[] {"kind", "name", "bytes", "share"}) if (h.get(k) != null) o.put(k, h.get(k));
            Map<String, Object> th = map(h.get("thread"));
            if (!th.isEmpty()) {
                Map<String, Object> t = new LinkedHashMap<>();
                for (String k : new String[] {"name", "job", "step"}) if (th.get(k) != null) t.put(k, th.get(k));
                if (th.get("frames") instanceof List<?> fr) t.put("stack_top", fr.subList(0, Math.min(25, fr.size())));
                o.put("thread", t);
            }
            Map<String, Object> c = map(h.get("cause"));
            if (!c.isEmpty()) {
                Map<String, Object> cause = new LinkedHashMap<>();
                for (String k : new String[] {"story", "findings", "batch"}) if (c.get(k) != null) cause.put(k, c.get(k));
                List<Object> flows = new ArrayList<>();
                for (Map<String, Object> fl : first(list(c.get("flows")), 10)) {
                    Map<String, Object> f = new LinkedHashMap<>(fl);
                    List<Map<String, Object>> st = list(fl.get("statements"));
                    if (!st.isEmpty()) {
                        List<Object> sts = new ArrayList<>();
                        for (Map<String, Object> x : first(st, 8)) {
                            Map<String, Object> y = new LinkedHashMap<>();
                            for (String k : new String[] {"role", "field", "runs", "sql"}) if (x.get(k) != null) y.put(k, x.get(k));
                            sts.add(y);
                        }
                        f.put("statements", sts);
                    }
                    flows.add(f);
                }
                if (!flows.isEmpty()) cause.put("data_flows", flows);
                if (c.get("data") != null) cause.put("collections", first(list(c.get("data")), 10));
                if (c.get("sources") != null) cause.put("sources", first(list(c.get("sources")), 10));
                o.put("cause", cause);
            }
            holders.add(o);
        }
        facts.put("holders", holders);

        List<Object> dom = new ArrayList<>();
        for (Map<String, Object> d : first(list(r.get("dominant")), 10)) {
            Map<String, Object> o = new LinkedHashMap<>();
            for (String k : new String[] {"class", "count", "bytes"}) if (d.get(k) != null) o.put(k, d.get(k));
            Map<String, Integer> owners = new LinkedHashMap<>();
            for (Map<String, Object> sm : list(d.get("samples"))) owners.merge(String.valueOf(sm.get("holder")), 1, Integer::sum);
            if (!owners.isEmpty()) o.put("sample_owners", owners);
            dom.add(o);
        }
        facts.put("big_classes_owners", dom);
        facts.put("biggest_objects", first(list(r.get("objects")), 10));
        facts.put("class_histogram_top", first(list(r.get("classes")), 25));
        if (r.get("notes") != null) facts.put("analyzer_notes", r.get("notes"));

        String json = Json.write(facts);
        if (json.length() > 60000) json = json.substring(0, 60000) + "...";
        String text = "You are a JVM memory and Java performance expert. Below is the automatic analysis of one HotSpot heap dump (.hprof) as JSON. "
            + "Sizes are in bytes. holders are the threads, static fields or GC roots that keep the most memory (bytes is an estimate of what they retain, share is the part of the heap); "
            + "for each, cause has what the analyzer found: a story of what is happening, findings, the collections the memory sits in, data flows (tables, Hibernate SQLs and "
            + "about how many database round trips the kept rows cost) and data sources (SQLs, URLs) still in memory. big_classes_owners tells which holder owns sample objects of the biggest classes. "
            + "Explain why the heap is this full: name the code (thread, job/step, stack frames) and the data responsible, say whether it looks like a leak, an unbounded result, a cache or normal load, "
            + "then list the fixes to try in the code, the queries and the JVM settings, most important first. Say when the data is too thin to tell. Be concrete and short, use short sections. "
            + "Write in Turkish. Do not use tools or read files.\n\nANALYSIS:\n" + json;
        return privacy ? redact(text) : text;
    }

    private static final Pattern IPV4 = Pattern.compile("(?<![\\d.])((?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)){3})(?::\\d{1,5})?(?![\\d.]*\\d)");
    private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}");
    private static final Pattern IBAN = Pattern.compile("(?<![A-Za-z0-9])[A-Z]{2}\\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?(?![A-Za-z0-9])");
    private static final Pattern CARD = Pattern.compile("(?<![\\d.])\\d(?:[ -]?\\d){12,18}(?![\\d.]*\\d)");
    private static final Pattern NATIONAL_ID = Pattern.compile("(?<![\\d.])[1-9]\\d{10}(?![\\d.]*\\d)");
    private static final Pattern SECRET = Pattern.compile("(?i)((?:password|passwd|pwd|secret|token|apikey|api_key)\\s*[=:]\\s*)[^\\s,;&\"']+");

    /** Replaces what identifies a person, an account or a host. One address always gets the same label, so the model can still tell them apart. */
    static String redact(String text) {
        Map<String, String> labels = new HashMap<>();
        String s = IPV4.matcher(text).replaceAll(m -> Matcher.quoteReplacement(labels.computeIfAbsent(m.group(1), k -> "ip-" + (labels.size() + 1))));
        s = EMAIL.matcher(s).replaceAll("[email]");
        s = IBAN.matcher(s).replaceAll("[iban]");
        s = CARD.matcher(s).replaceAll(m -> luhn(m.group().replaceAll("\\D", "")) ? "[card]" : Matcher.quoteReplacement(m.group()));
        s = NATIONAL_ID.matcher(s).replaceAll(m -> turkishId(m.group()) ? "[national-id]" : m.group());
        s = SECRET.matcher(s).replaceAll("$1[secret]");
        return s;
    }

    private static boolean luhn(String d) {
        if (d.length() < 13 || d.length() > 19) return false;
        int sum = 0;
        boolean dbl = false;
        for (int i = d.length() - 1; i >= 0; i--) { int n = d.charAt(i) - '0'; if (dbl && (n *= 2) > 9) n -= 9; sum += n; dbl = !dbl; }
        return sum % 10 == 0;
    }

    private static boolean turkishId(String d) {
        int[] v = d.chars().map(c -> c - '0').toArray();
        int odd = v[0] + v[2] + v[4] + v[6] + v[8], even = v[1] + v[3] + v[5] + v[7];
        int d10 = ((odd * 7 - even) % 10 + 10) % 10;
        return d10 == v[9] && (odd + even + v[9]) % 10 == v[10];
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) { return o instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of(); }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Object o) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (o instanceof List<?> l) for (Object x : l) if (x instanceof Map<?, ?> m) out.add((Map<String, Object>) m);
        return out;
    }

    private static <T> List<T> first(List<T> l, int n) { return l.subList(0, Math.min(n, l.size())); }
}
