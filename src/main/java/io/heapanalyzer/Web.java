package io.heapanalyzer;

import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import jakarta.servlet.annotation.WebListener;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.regex.Matcher;

/** Pages: dumps (inbox), upload, server files, analyses, help, one analysis; actions start, stop, delete and the chunked upload. */
@WebServlet(urlPatterns = {"", "/analyze", "/a/*", "/upload/*", "/browse", "/analyses", "/help", "/settings", "/settings/*", "/remote/*", "/inbox/delete"})
public class Web extends HttpServlet {

    @WebListener
    public static class Life implements ServletContextListener {
        @Override public void contextInitialized(ServletContextEvent e) {
            String p = e.getServletContext().getRealPath("/WEB-INF/classes");
            Jobs.classes = p == null ? null : Path.of(p);
            Jobs.prepare();
            Jobs.startCleanup();
        }
        @Override public void contextDestroyed(ServletContextEvent e) { Jobs.shutdown(); }
    }

    /** Changes with every deployment, so browsers fetch the new style sheet and script. */
    private static final String ASSETS = Long.toString(System.currentTimeMillis(), 36);
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm").withZone(ZoneId.systemDefault());

    // ---------------------------------------------------------------- icons (inline svg, stroke = currentColor)

    private static String icon(String d) {
        return "<svg class=\"ico\" viewBox=\"0 0 24 24\" aria-hidden=\"true\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"" + d + "\"/></svg>";
    }
    private static final String I_UPLOAD = "M12 15V4M7 9l5-5 5 5M4 20h16";
    private static final String I_FOLDER = "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z";
    private static final String I_LIST ="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01";
    private static final String I_GEAR = "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z";
    private static final String I_FILE = "M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8zM14 3v5h5";

    // ---------------------------------------------------------------- routing

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
        headers(res);
        req.setCharacterEncoding("UTF-8");
        String path = path(req);
        switch (path) {
            case "", "/" -> { html(res, index(req, null, null, null)); return; }
            // older addresses
            case "/upload" -> { res.sendRedirect(req.getContextPath() + "/?al=yerel#ekle"); return; }
            case "/browse" -> { String d = req.getParameter("dir"); res.sendRedirect(req.getContextPath() + "/?al=sunucu" + (d == null ? "" : "&dir=" + url(d)) + "#ekle"); return; }
            case "/help" -> { res.sendRedirect(req.getContextPath() + "/settings"); return; }
            case "/analyses" -> { html(res, analyses(req)); return; }
            case "/settings" -> { html(res, settings(req, null, null, null, null)); return; }
            case "/upload/status" -> {
                try { json(res, 200, Uploads.status(req.getParameter("name"), longParam(req, "size"))); }
                catch (Uploads.Bad e) { json(res, e.status, Map.of("error", e.getMessage())); }
                return;
            }
            default -> { }
        }
        if (path.startsWith("/a/")) {
            String[] parts = path.substring(3).split("/", 2);
            String id = parts[0];
            if (!Jobs.validId(id) || !Files.isDirectory(Jobs.dir(id))) { res.sendError(404); return; }
            if (parts.length == 2 && parts[1].equals("result.json")) {
                Path r = Jobs.dir(id).resolve("result.json");
                if (!Files.exists(r)) { res.sendError(404); return; }
                res.setContentType("application/json;charset=UTF-8");
                res.setHeader("Content-Disposition", "attachment; filename=\"" + id + ".json\"");
                Files.copy(r, res.getOutputStream());
                return;
            }
            if (parts.length == 1) { html(res, analysis(req, id)); return; }
        }
        res.sendError(404);
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException {
        headers(res);
        if (!sameOrigin(req)) { res.sendError(403, "Farklı bir siteden gelen istek reddedildi."); return; }
        req.setCharacterEncoding("UTF-8");
        String path = path(req);
        String ctx = req.getContextPath();
        switch (path) {
            case "/analyze" -> {
                Path d = req.getParameter("path") != null ? Jobs.serverDump(req.getParameter("path")) : Jobs.dump(req.getParameter("file"));
                if (d == null) { res.sendError(400, "Bu dosya bulunamadı, izin verilen klasörlerin dışında ya da root'a ait bir klasörde."); return; }
                res.sendRedirect(ctx + "/a/" + Jobs.start(d, req.getParameter("mask") != null));
                return;
            }
            case "/inbox/delete" -> {
                Path d = Jobs.dump(req.getParameter("file"));
                if (d == null) { res.sendError(400, "Bu dosya gelen kutusunda yok."); return; }
                if (!Jobs.deleteDump(d)) { res.sendError(409, "Bu dosya şu anda analiz ediliyor."); return; }
                res.sendRedirect(ctx + "/");
                return;
            }
            case "/upload/chunk" -> {
                try {
                    long done = Uploads.chunk(req.getParameter("name"), longParam(req, "size"), longParam(req, "offset"), req.getContentLengthLong(), req.getInputStream());
                    json(res, 200, Map.of("offset", done));
                } catch (Uploads.Bad e) {
                    json(res, e.status, e.offset >= 0 ? Map.of("error", e.getMessage(), "offset", e.offset) : Map.of("error", e.getMessage()));
                }
                return;
            }
            case "/upload/done" -> {
                try {
                    Path d = Uploads.done(req.getParameter("name"), longParam(req, "size"));
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("file", d.getFileName().toString());
                    if (req.getParameter("start") != null) m.put("analysis", Jobs.start(d, req.getParameter("mask") != null));
                    json(res, 200, m);
                } catch (Uploads.Bad e) {
                    json(res, e.status, Map.of("error", e.getMessage()));
                }
                return;
            }
            case "/remote/start" -> {
                try {
                    Remote.start(req.getParameter("host"), req.getParameter("port"), req.getParameter("user"), req.getParameter("pass"), req.getParameter("path"),
                            req.getParameter("name"), req.getParameter("start") != null, req.getParameter("mask") != null);
                    res.sendRedirect(ctx + "/?al=uzak#ekle");
                } catch (Uploads.Bad e) {
                    Map<String, String> form = new HashMap<>();
                    for (String k : new String[]{"host", "port", "user", "path", "name", "start", "mask"}) if (req.getParameter(k) != null) form.put(k, req.getParameter(k));
                    res.setStatus(e.status);
                    html(res, index(req, "uzak", e.getMessage(), form));
                }
                return;
            }
            case "/settings" -> {
                Map<String, String> form = new LinkedHashMap<>();
                for (String k : Settings.EDITABLE) if (req.getParameter(k) != null) form.put(k, req.getParameter(k));
                try {
                    Settings.save(form);
                    Jobs.prepare();
                    res.sendRedirect(ctx + "/settings?kaydedildi=1#ayarlar");
                } catch (Settings.Bad e) {
                    res.setStatus(400);
                    html(res, settings(req, e.getMessage(), form, null, null));
                }
                return;
            }
            case "/settings/ai" -> {
                String text = req.getParameter("config"), model = req.getParameter("model");
                String bad = Ai.problem(text, model);
                if (bad == null) {
                    try { Ai.save(text, model); Ai.forget(); } catch (IOException | RuntimeException e) { bad = "Kaydedilemedi: " + e.getMessage(); }
                }
                if (bad == null) { res.sendRedirect(ctx + "/settings?ai=1#ai"); return; }
                res.setStatus(400);
                html(res, settings(req, null, null, bad, text));
                return;
            }
            case "/remote/cancel" -> { Remote.cancel(req.getParameter("id")); res.sendRedirect(ctx + "/?al=uzak#ekle"); return; }
            case "/upload/cancel" -> {
                Uploads.cancel(req.getParameter("name"), longParam(req, "size"));
                if (req.getParameter("form") != null) res.sendRedirect(ctx + "/?al=yerel#ekle");
                else json(res, 200, Map.of("ok", true));
                return;
            }
            default -> { }
        }
        if (path.startsWith("/a/")) {
            String[] parts = path.substring(3).split("/", 2);
            if (parts.length == 2 && Jobs.validId(parts[0])) {
                switch (parts[1]) {
                    case "stop" -> { Jobs.stop(parts[0]); res.sendRedirect(ctx + "/a/" + parts[0]); return; }
                    case "delete" -> { Ai.stop(parts[0]); Jobs.delete(parts[0]); res.sendRedirect(ctx + "/analyses"); return; }
                    case "ai", "ai-ask" -> {
                        boolean privacy = req.getParameter("privacy") != null;
                        String bad = parts[1].equals("ai") ? Ai.start(parts[0], req.getParameter("model"), privacy)
                                : Ai.followUp(parts[0], req.getParameter("question"), req.getParameter("model"), privacy);
                        res.sendRedirect(ctx + "/a/" + parts[0] + (bad == null ? "" : "?ai_hata=" + url(bad)) + "#ai");
                        return;
                    }
                    case "ai-stop" -> { Ai.stop(parts[0]); res.sendRedirect(ctx + "/a/" + parts[0] + "#ai"); return; }
                    default -> { }
                }
            }
        }
        res.sendError(404);
    }

    private static String path(HttpServletRequest req) { return req.getServletPath() + (req.getPathInfo() == null ? "" : req.getPathInfo()); }

    private static long longParam(HttpServletRequest req, String name) {
        try { return Long.parseLong(req.getParameter(name)); } catch (NumberFormatException e) { return -1; }
    }

    private static boolean sameOrigin(HttpServletRequest req) {
        String o = req.getHeader("Origin");
        if (o == null) o = req.getHeader("Referer");
        if (o == null) return true;
        try {
            URI u = URI.create(o);
            int port = u.getPort() < 0 ? ("https".equals(u.getScheme()) ? 443 : 80) : u.getPort();
            return req.getServerName().equalsIgnoreCase(u.getHost()) && req.getServerPort() == port;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static void headers(HttpServletResponse res) {
        res.setHeader("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Referrer-Policy", "same-origin");
        res.setHeader("Cache-Control", "no-store");
    }

    private static void html(HttpServletResponse res, String body) throws IOException {
        res.setContentType("text/html;charset=UTF-8");
        res.getOutputStream().write(body.getBytes(StandardCharsets.UTF_8));
    }

    private static void json(HttpServletResponse res, int status, Map<String, ?> m) throws IOException {
        res.setStatus(status);
        res.setContentType("application/json;charset=UTF-8");
        res.getOutputStream().write(Json.write(m).getBytes(StandardCharsets.UTF_8));
    }

    // ---------------------------------------------------------------- layout

    private static String page(HttpServletRequest req, String active, String title, String body, int refresh) {
        String ctx = esc(req.getContextPath());
        int running = Jobs.activeCount();
        StringBuilder nav = new StringBuilder();
        nav.append(navItem(ctx, "/", I_FILE, "Dump'lar", active, ""));
        nav.append(navItem(ctx, "/analyses", I_LIST, "Analizler", active, running > 0 ? "<span class=\"badge\">" + running + "</span>" : ""));
        nav.append(navItem(ctx, "/settings", I_GEAR, "Uygulama Ayarları", active, ""));
        return "<!doctype html><html lang=\"tr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + (refresh > 0 ? "<meta http-equiv=\"refresh\" content=\"" + refresh + "\">" : "")
                + "<title>" + esc(title) + " · Heap Dump Analyzer</title><link rel=\"icon\" type=\"image/svg+xml\" href=\"" + ctx + "/static/logo.svg?v=" + ASSETS + "\"><link rel=\"stylesheet\" href=\"" + ctx + "/static/app.css?v=" + ASSETS + "\">"
                + "<script src=\"" + ctx + "/static/app.js?v=" + ASSETS + "\" defer></script></head><body data-ctx=\"" + ctx + "\"" + (refresh < 0 ? " data-refresh=\"" + -refresh + "\"" : "") + ">"
                + "<header><div class=\"bar\"><a class=\"brand\" href=\"" + ctx + "/\"><img class=\"logo\" src=\"" + ctx + "/static/logo.svg?v=" + ASSETS + "\" alt=\"\" width=\"44\" height=\"44\"><span class=\"name\"><span class=\"n1\">Heap Dump</span><span class=\"n2\">Analyzer</span></span></a>"
                + "<span class=\"htag\">JVM · BELLEK</span>"
                + "<nav aria-label=\"Ana menü\">" + nav + "</nav></div></header><main>"
                + body + "</main></body></html>";
    }

    private static String navItem(String ctx, String href, String ico, String label, String active, String extra) {
        boolean on = href.equals(active);
        return "<a href=\"" + ctx + href + "\"" + (on ? " class=\"on\" aria-current=\"page\"" : "") + ">" + icon(ico) + "<span>" + label + "</span>" + extra + "</a>";
    }

    private static String analyzeForm(String ctx, String field, String value) {
        return "<form method=\"post\" action=\"" + ctx + "/analyze\" class=\"inline\"><input type=\"hidden\" name=\"" + field + "\" value=\"" + esc(value) + "\">"
                + "<input type=\"hidden\" name=\"mask\" value=\"1\" class=\"mask\"><button>Analiz et</button></form>";
    }

    // ---------------------------------------------------------------- dumps (home): the inbox and the three ways to add a dump

    private static final String[][] TABS = {{"sunucu", "Sunucudan Al"}, {"uzak", "Başka Sunucudan Al"}, {"yerel", "Lokalden Yükle"}};

    private String index(HttpServletRequest req, String forced, String error, Map<String, String> form) throws IOException {
        String ctx = esc(req.getContextPath());
        String asked = forced != null ? forced : req.getParameter("al");
        String tab = Arrays.stream(TABS).anyMatch(t -> t[0].equals(asked)) ? asked : "sunucu";
        StringBuilder b = new StringBuilder();
        b.append("<h1>Dump'lar</h1>");

        for (String id : Jobs.ids()) {
            if (!Jobs.active(id)) continue;
            Map<String, Object> meta = Jobs.json(Jobs.dir(id).resolve("meta.json"));
            Map<String, Object> pr = Jobs.json(Jobs.dir(id).resolve("progress.json"));
            double pct = pr == null ? 0 : dbl(pr.get("percent"));
            b.append("<a class=\"card live\" href=\"").append(ctx).append("/a/").append(esc(id)).append("\"><div class=\"row\"><span><span class=\"tag info\">Analiz</span> <code>")
                    .append(esc(meta == null ? id : str(meta.get("file")))).append("</code></span><span class=\"muted\">")
                    .append(esc(pr == null ? "Başlıyor" : str(pr.get("phase")))).append(" · ").append(String.format(Locale.ROOT, "%%%.0f", pct)).append("</span></div>")
                    .append("<progress max=\"100\" value=\"").append(String.format(Locale.ROOT, "%.1f", pct)).append("\"></progress></a>");
        }
        for (Remote.Transfer t : Remote.list()) {
            if (!t.active()) continue;
            b.append("<a class=\"card live\" href=\"").append(ctx).append("/?al=uzak#ekle\"><div class=\"row\"><span><span class=\"tag info\">Aktarım</span> <code>").append(esc(t.name))
                    .append("</code> <span class=\"muted small\">").append(esc(t.user + "@" + t.host)).append("</span></span><span class=\"muted\">").append(transferText(t)).append("</span></div>")
                    .append(transferBar(t)).append("</a>");
        }

        List<Jobs.Dump> dumps = Jobs.dumps();
        long free = Uploads.free();
        b.append("<div class=\"section-head\"><h2>Yüklü dump'lar</h2>").append(dumps.isEmpty() ? "" : maskOption()).append("</div>");
        if (dumps.isEmpty()) {
            b.append("<div class=\"empty\">").append(icon(I_FILE)).append("<div><strong>Henüz dump yok.</strong><br><span class=\"muted\">Aşağıdan sunucudan seçin, başka bir sunucudan çekin ya da bilgisayarınızdan yükleyin.</span></div></div>");
        } else {
            b.append("<table class=\"list\"><thead><tr><th>Dosya</th><th class=\"num\">Boyut</th><th class=\"hide-sm\">Geliş</th><th></th></tr></thead><tbody>");
            for (Jobs.Dump d : dumps) {
                b.append("<tr><td><code>").append(esc(d.name())).append("</code>").append(d.settling() ? " <span class=\"tag warn\">kopyalanıyor olabilir</span>" : "").append("</td><td class=\"num\">")
                        .append(bytes(d.size())).append("</td><td class=\"hide-sm\">").append(TIME.format(Instant.ofEpochMilli(d.arrived()))).append(expires(Jobs.dumpExpires(d.arrived()))).append("</td><td><div class=\"acts\">")
                        .append(analyzeForm(ctx, "file", d.name()))
                        .append("<form method=\"post\" action=\"").append(ctx).append("/inbox/delete\" data-confirm=\"").append(esc(d.name())).append(" silinsin mi? Bu geri alınamaz.\">")
                        .append("<input type=\"hidden\" name=\"file\" value=\"").append(esc(d.name())).append("\"><button class=\"ghost\" title=\"Dosyayı sil\">Sil</button></form>")
                        .append("</div></td></tr>");
            }
            b.append("</tbody></table>");
        }
        b.append("<p class=\"muted small\">Klasör: <code>").append(esc(Jobs.inbox().toString())).append("</code>").append(free >= 0 ? " · boş alan " + bytes(free) : "").append("</p>");

        b.append("<section class=\"card add\" id=\"ekle\"><h2>Dump ekle</h2><nav class=\"tabs\" aria-label=\"Dump ekleme yolu\">");
        for (int i = 0; i < TABS.length; i++) {
            boolean on = TABS[i][0].equals(tab);
            b.append("<a href=\"").append(ctx).append("/?al=").append(TABS[i][0]).append("#ekle\"").append(on ? " class=\"on\" aria-current=\"page\"" : "").append("><span class=\"n\">").append(i + 1)
                    .append("</span>").append(TABS[i][1]).append("</a>");
        }
        b.append("</nav>");
        switch (tab) {
            case "uzak" -> remotePanel(b, ctx, error, form == null ? Map.of() : form);
            case "yerel" -> uploadPanel(b, ctx);
            default -> serverPanel(b, ctx, req.getParameter("dir"));
        }
        b.append("</section>");
        boolean live = Jobs.activeCount() > 0 || Remote.activeCount() > 0;
        // the page reloads itself while work runs, but never under a running upload or a half-filled form (app.js)
        return page(req, "/", "Dump'lar", b.toString(), live ? -5 : 0);
    }

    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("dd.MM.yyyy").withZone(ZoneId.systemDefault());

    /** "dd.MM.yyyy silinecek" under a date, for what the daily cleanup deletes; nothing when it is kept. */
    private static String expires(long at) {
        return at == 0 ? "" : "<div class=\"muted small\" title=\"Günlük temizlik bu tarihten sonraki ilk çalışmada siler\">" + DAY.format(Instant.ofEpochMilli(at)) + " silinecek</div>";
    }

    /** One switch for all the Analiz et buttons of a list; app.js applies it to the form that is sent. Without script, values stay hidden. */
    private static String maskOption() {
        return "<label class=\"check\" title=\"Sonuçtaki SQL metinlerinde değerler ve sayılar, adreslerde parametre değerleri ? ile gösterilir\"><input type=\"checkbox\" id=\"maskAll\" checked> SQL ve URL değerlerini gizle</label>";
    }

    // ---------------------------------------------------------------- 1. a dump already on this server

    private static void serverPanel(StringBuilder b, String ctx, String asked) {
        List<Path> roots = Jobs.roots();
        Path dir = asked == null || asked.isBlank() ? null : Jobs.serverDir(asked);
        b.append("<p class=\"muted\">Bu sunucudaki izin verilen klasörlerden bir dump seçin. Dosya olduğu yerden okunur; kopyalanmaz, taşınmaz.</p>");
        b.append("<form method=\"get\" action=\"").append(ctx).append("/\" class=\"pathbar\"><input type=\"hidden\" name=\"al\" value=\"sunucu\"><input type=\"text\" name=\"dir\" aria-label=\"Klasör yolu\" placeholder=\"Klasör yolunu yapıştırın, örn. ")
                .append(esc(roots.get(0).toString())).append("\" value=\"").append(esc(dir == null && asked != null ? asked : "")).append("\" spellcheck=\"false\" autocomplete=\"off\"><button class=\"secondary\">Git</button></form>");
        if (asked != null && !asked.isBlank() && dir == null)
            b.append("<div class=\"error\">Bu klasör açılamıyor: yok, izin verilen klasörlerin dışında ya da root'a ait.</div>");
        String base = ctx + "/?al=sunucu&amp;dir=";

        if (dir == null) {
            b.append("<table class=\"list\"><thead><tr><th>İzin verilen klasörler</th></tr></thead><tbody>");
            for (Path r : roots) {
                boolean ok = Jobs.serverDir(r.toString()) != null;
                String why = !Files.isDirectory(r) ? "yok" : "root'a ait, açılamaz";
                b.append("<tr><td>").append(ok ? "<a class=\"entry\" href=\"" + base + url(r.toString()) + "#ekle\">" : "<span class=\"entry muted\">").append(icon(I_FOLDER))
                        .append("<code>").append(esc(r.toString())).append("</code>").append(ok ? "</a>" : " <span class=\"tag\">" + why + "</span></span>").append("</td></tr>");
            }
            b.append("</tbody></table>");
            return;
        }

        Path root = Jobs.rootOf(dir);
        b.append("<div class=\"section-head\"><nav class=\"crumbs path\" aria-label=\"Klasör\"><a href=\"").append(ctx).append("/?al=sunucu#ekle\">Klasörler</a>");
        Path cur = root;
        b.append("<span class=\"sep\">›</span><a href=\"").append(base).append(url(root.toString())).append("#ekle\"><code>").append(esc(root.toString())).append("</code></a>");
        for (Path seg : root.relativize(dir)) {
            if (seg.toString().isEmpty()) continue;
            cur = cur.resolve(seg);
            b.append("<span class=\"sep\">/</span><a href=\"").append(base).append(url(cur.toString())).append("#ekle\"><code>").append(esc(seg.toString())).append("</code></a>");
        }
        List<Jobs.Entry> entries = Jobs.list(dir);
        b.append("</nav></div>");
        b.append("<table class=\"list\"><thead><tr><th>Ad</th><th class=\"num\">Boyut</th><th class=\"hide-sm\">Değiştirilme</th><th></th></tr></thead><tbody>");
        if (!dir.equals(root) && dir.getParent() != null)
            b.append("<tr><td colspan=\"4\"><a class=\"entry\" href=\"").append(base).append(url(dir.getParent().toString())).append("#ekle\">").append(icon(I_FOLDER)).append("..</a></td></tr>");
        int files = 0;
        for (Jobs.Entry e : entries) {
            if (e.dir() && e.locked()) {
                b.append("<tr><td colspan=\"4\"><span class=\"entry muted\" title=\"root'a ait klasörler açılmaz\">").append(icon(I_FOLDER)).append(esc(e.name()))
                        .append(" <span class=\"tag\">root</span></span></td></tr>");
                continue;
            }
            if (e.dir()) {
                b.append("<tr><td colspan=\"4\"><a class=\"entry\" href=\"").append(base).append(url(e.path().toString())).append("#ekle\">").append(icon(I_FOLDER))
                        .append(esc(e.name())).append("</a></td></tr>");
                continue;
            }
            files++;
            boolean plain = e.name().toLowerCase(Locale.ROOT).endsWith(".hprof");
            b.append("<tr><td><span class=\"entry\">").append(icon(I_FILE)).append("<code>").append(esc(e.name())).append("</code></span>")
                    .append(plain ? "" : " <span class=\"tag warn\">sıkıştırılmış, önce açılmalı</span>").append("</td><td class=\"num\">").append(bytes(e.size()))
                    .append("</td><td class=\"hide-sm\">").append(TIME.format(Instant.ofEpochMilli(e.modified()))).append("</td><td>")
                    .append(plain ? analyzeForm(ctx, "path", e.path().toString()) : "").append("</td></tr>");
        }
        if (files == 0) b.append("<tr><td colspan=\"4\" class=\"muted\">Bu klasörde .hprof dosyası yok").append(entries.isEmpty() ? "" : "; alt klasörlere bakın").append(".</td></tr>");
        b.append("</tbody></table>");
    }

    private static String url(String s) { return URLEncoder.encode(s, StandardCharsets.UTF_8); }

    // ---------------------------------------------------------------- 2. a dump on another server, over SSH

    private static void remotePanel(StringBuilder b, String ctx, String error, Map<String, String> f) {
        b.append("<p class=\"muted\">Dump SSH (scp) ile çekilip <code>").append(esc(Jobs.inbox().toString()))
                .append("</code> klasörüne kaydedilir; adda <code>/</code> kullanılırsa bu klasörün altında alt klasör açılır. Şifre saklanmaz; yalnızca aktarım başlarken kullanılır.</p>");
        if (error != null) b.append("<div class=\"error\">").append(esc(error)).append("</div>");
        b.append("<form method=\"post\" action=\"").append(ctx).append("/remote/start\" class=\"grid-form\" autocomplete=\"off\">")
                .append(field("host", "Sunucu", "text", f.get("host"), "app01.ornek.local ya da 10.0.0.15", "wide", true))
                .append(field("port", "Port", "number", f.getOrDefault("port", "22"), "22", "narrow", false))
                .append(field("user", "Kullanıcı", "text", f.get("user"), "kullanıcı adı", "", true))
                .append(field("pass", "Şifre", "password", null, "", "", true))
                .append(field("path", "Dump dosyasının yolu", "text", f.get("path"), "/var/dumps/java_pid1234.hprof", "full", true))
                .append(field("name", "Kaydedilecek ad (isteğe bağlı)", "text", f.get("name"), "boş bırakılırsa dosyanın kendi adı; klasör için: test-dumps/abc.hprof", "full", false))
                .append("<div class=\"opts full\"><label class=\"check\"><input type=\"checkbox\" name=\"start\" value=\"1\"").append(f.isEmpty() || f.containsKey("start") ? " checked" : "").append("> Aktarım bitince analizi başlat</label>")
                .append("<label class=\"check\"><input type=\"checkbox\" name=\"mask\" value=\"1\"").append(f.isEmpty() || f.containsKey("mask") ? " checked" : "").append("> SQL ve URL değerlerini gizle</label>")
                .append("<button>Dump'ı çek</button></div></form>");
        List<Remote.Transfer> ts = Remote.list();
        if (ts.isEmpty()) return;
        b.append("<h3>Aktarımlar</h3><table class=\"list\"><thead><tr><th>Dosya</th><th class=\"hide-sm\">Kaynak</th><th>Durum</th><th></th></tr></thead><tbody>");
        for (Remote.Transfer t : ts) {
            b.append("<tr><td><code>").append(esc(t.name)).append("</code>").append(t.active() ? transferBar(t) : "").append("</td><td class=\"hide-sm\"><code class=\"addr\">").append(esc(t.source())).append("</code></td><td>");
            switch (t.state) {
                case "done" -> b.append("<span class=\"tag ok\">Tamamlandı</span> <span class=\"muted small\">").append(bytes(t.size)).append("</span>")
                        .append(t.analysis != null ? " · <a href=\"" + ctx + "/a/" + esc(t.analysis) + "\">analiz</a>" : "");
                case "failed" -> b.append("<span class=\"tag bad\">Başarısız</span><div class=\"small\">").append(esc(t.error)).append("</div>");
                case "cancelled" -> b.append("<span class=\"tag\">İptal edildi</span>");
                default -> b.append("<span class=\"muted\">").append(transferText(t)).append("</span>");
            }
            b.append("</td><td class=\"num\"><form method=\"post\" action=\"").append(ctx).append("/remote/cancel\"").append(t.active() ? " data-confirm=\"Aktarım durdurulsun ve gelen kısım silinsin mi?\"" : "")
                    .append("><input type=\"hidden\" name=\"id\" value=\"").append(esc(t.id)).append("\"><button class=\"ghost\">").append(t.active() ? "İptal et" : "Kaldır").append("</button></form></td></tr>");
        }
        b.append("</tbody></table>");
    }

    private static String field(String name, String label, String type, String value, String hint, String cls, boolean required) {
        return "<label class=\"field " + cls + "\"><span>" + esc(label) + "</span><input type=\"" + type + "\" name=\"" + name + "\"" + (value == null ? "" : " value=\"" + esc(value) + "\"")
                + (hint.isEmpty() ? "" : " placeholder=\"" + esc(hint) + "\"") + (required ? " required" : "") + (type.equals("number") ? " min=\"1\" max=\"65535\"" : "")
                + (type.equals("password") ? " autocomplete=\"new-password\"" : " spellcheck=\"false\"") + "></label>";
    }

    private static String transferText(Remote.Transfer t) {
        return switch (t.state) {
            case "connecting" -> "Bağlanıyor…";
            case "checking" -> "Kontrol ediliyor…";
            default -> t.size > 0 ? bytes(t.done()) + " / " + bytes(t.size) + String.format(Locale.ROOT, " · %%%.0f", 100.0 * t.done() / t.size) : bytes(t.done());
        };
    }

    private static String transferBar(Remote.Transfer t) {
        return t.size > 0 ? "<progress max=\"1000\" value=\"" + 1000 * t.done() / t.size + "\"></progress>" : "<progress></progress>";
    }

    // ---------------------------------------------------------------- 3. a dump on the user's computer

    private static void uploadPanel(StringBuilder b, String ctx) throws IOException {
        long free = Uploads.free();
        b.append("<p class=\"muted\">Dosya tarayıcıdan parça parça yüklenir").append(free >= 0 ? " (boş alan " + bytes(free) + ")" : "")
                .append(". Bağlantı koparsa aynı dosyayı yeniden seçin; kaldığı yerden devam eder.</p>");
        b.append("<div id=\"upload\">")
                .append("<label class=\"drop\" id=\"drop\"><input type=\"file\" id=\"file\">").append(icon(I_UPLOAD))
                .append("<strong id=\"dropTitle\">.hprof dosyasını buraya sürükleyin</strong><span class=\"muted\" id=\"dropSub\">ya da seçmek için tıklayın · JDK 17+, sıkıştırılmamış</span></label>")
                .append("<div class=\"opts\"><label class=\"check\"><input type=\"checkbox\" id=\"auto\" checked> Yükleme bitince analizi başlat</label>")
                .append("<label class=\"check\"><input type=\"checkbox\" id=\"mask\" checked> SQL ve URL değerlerini gizle</label>")
                .append("<button id=\"go\" disabled>Yüklemeyi başlat</button></div>")
                .append("<div id=\"prog\" hidden><progress id=\"bar\" max=\"1000\" value=\"0\"></progress><div class=\"row\"><span id=\"ptext\"></span><span class=\"muted\" id=\"pspeed\"></span></div>")
                .append("<div class=\"opts\"><button id=\"pause\" class=\"secondary\">Duraklat</button><button id=\"cancel\" class=\"ghost\">İptal et</button></div></div>")
                .append("<div id=\"msg\" role=\"status\"></div></div>");

        List<Uploads.Partial> ps = Uploads.partials();
        if (ps.isEmpty()) return;
        b.append("<h3>Yarım kalan yüklemeler</h3><table class=\"list\"><thead><tr><th>Dosya</th><th class=\"num\">Gelen</th><th class=\"hide-sm\">Son parça</th><th></th></tr></thead><tbody>");
        for (Uploads.Partial p : ps) {
            b.append("<tr><td><code>").append(esc(p.name())).append("</code><progress max=\"1000\" value=\"").append(p.size() > 0 ? 1000 * p.done() / p.size() : 0).append("\"></progress></td><td class=\"num\">")
                    .append(bytes(p.done())).append(" / ").append(bytes(p.size())).append("</td><td class=\"hide-sm\">").append(TIME.format(Instant.ofEpochMilli(p.modified()))).append("</td><td>")
                    .append("<form method=\"post\" action=\"").append(ctx).append("/upload/cancel\" class=\"inline\" data-confirm=\"Yarım kalan yükleme silinsin mi?\">")
                    .append("<input type=\"hidden\" name=\"form\" value=\"1\"><input type=\"hidden\" name=\"name\" value=\"").append(esc(p.name())).append("\">")
                    .append("<input type=\"hidden\" name=\"size\" value=\"").append(p.size()).append("\"><button class=\"ghost\">Sil</button></form></td></tr>");
        }
        b.append("</tbody></table>");
    }

    // ---------------------------------------------------------------- analyses

    private String analyses(HttpServletRequest req) throws IOException {
        String ctx = esc(req.getContextPath());
        List<String> ids = Jobs.ids();
        StringBuilder b = new StringBuilder("<h1>Analizler</h1>");
        if (ids.isEmpty()) b.append("<div class=\"empty\">").append(icon(I_LIST)).append("<div><strong>Henüz analiz yok.</strong><br><span class=\"muted\"><a href=\"")
                .append(ctx).append("/\">Dump'lar</a> sayfasından bir dosya seçip Analiz et'e basın.</span></div></div>");
        else b.append(analysisTable(ctx, ids));
        return page(req, "/analyses", "Analizler", b.toString(), Jobs.activeCount() > 0 ? 5 : 0);
    }

    private static String analysisTable(String ctx, List<String> ids) {
        StringBuilder b = new StringBuilder("<table class=\"list\"><thead><tr><th>Dosya</th><th class=\"hide-sm\">Başlangıç</th><th>Durum</th><th>En çok tutan</th><th></th></tr></thead><tbody>");
        for (String id : ids) {
            Map<String, Object> meta = Jobs.json(Jobs.dir(id).resolve("meta.json"));
            if (meta == null) continue;
            String st = Jobs.state(id);
            String top = "", took = "";
            if ("done".equals(st)) {
                Map<String, Object> r = Jobs.json(Jobs.dir(id).resolve("result.json"));
                List<Map<String, Object>> hs = r == null ? List.of() : list(r.get("holders"));
                if (!hs.isEmpty()) top = "<code>" + esc(str(hs.get(0).get("name"))) + "</code> <span class=\"muted\">~" + bytes(num(hs.get(0).get("bytes"))) + "</span>";
                if (r != null) took = " <span class=\"muted small\">" + String.format(Locale.ROOT, "%.0f sn", dbl(map(r.get("summary")).get("seconds"))) + "</span>";
            }
            b.append("<tr><td><a href=\"").append(ctx).append("/a/").append(esc(id)).append("\"><code>").append(esc(str(meta.get("file")))).append("</code></a><div class=\"muted small\">")
                    .append(bytes(num(meta.get("size")))).append("</div></td><td class=\"hide-sm\">").append(TIME.format(Instant.ofEpochMilli(num(meta.get("created")))))
                    .append(Jobs.active(id) ? "" : expires(Jobs.resultExpires(num(meta.get("created"))))).append("</td><td>")
                    .append(stateTag(st)).append(took).append("</td><td>").append(top).append("</td>");
            b.append("<td class=\"num\">");
            if (!Jobs.active(id)) b.append("<form method=\"post\" action=\"").append(ctx).append("/a/").append(esc(id)).append("/delete\" data-confirm=\"Bu analizin sonucu silinsin mi? Dump dosyası silinmez.\"><button class=\"ghost\">Sil</button></form>");
            b.append("</td></tr>");
        }
        return b.append("</tbody></table>").toString();
    }

    // ---------------------------------------------------------------- application settings

    private String settings(HttpServletRequest req, String error, Map<String, String> form, String aiError, String aiText) {
        String ctx = esc(req.getContextPath());
        long free = Uploads.free();
        StringBuilder b = new StringBuilder("<h1>Uygulama Ayarları</h1>");
        b.append("<section class=\"card\" id=\"ayarlar\"><h2>Ayarlar</h2><p class=\"muted\">Değişiklikler online olarak değiştirilir, restart gerekli değildir.</p>");
        if (error != null) b.append("<div class=\"error\">").append(esc(error)).append("</div>");
        else if (req.getParameter("kaydedildi") != null) b.append("<div class=\"saved\">Ayarlar kaydedildi ve geçerli.</div>");
        b.append("<form method=\"post\" action=\"").append(ctx).append("/settings\"><div class=\"scroll\"><table class=\"settings\"><thead><tr><th>Ayar</th><th>Değer</th><th class=\"hide-sm\">Açıklama</th></tr></thead><tbody>")
                .append(setting(form, "HEAP_ANALYZER_INBOX", Jobs.inbox().toString(), "Dump'ların kaydedildiği klasör: yüklenen ve başka sunucudan çekilen dosyalar buraya gelir; yoksa oluşturulur. Varsayılan: JVM'in çalıştığı klasörde dumps" + (free >= 0 ? " · boş alan " + bytes(free) : "")))
                .append(setting(form, "HEAP_ANALYZER_ROOTS", joinRoots(), "Sunucudan Al sekmesinin açabildiği klasörler, : ya da , ile ayrılır; verilmezse dump klasörü. root'a ait klasörler açılmaz"))
                .append(setting(form, "HEAP_ANALYZER_DUMP_DAYS", String.valueOf(Jobs.dumpDays()), "Dump klasöründeki dosyaların silinmeden önce kaldığı gün; 0 silmez. Diğer klasörlerdeki dosyalara dokunulmaz"))
                .append(setting(form, "HEAP_ANALYZER_RESULT_DAYS", String.valueOf(Jobs.resultDays()), "Analiz sonuçlarının saklandığı gün; 0 silmez"))
                .append(setting(form, "HEAP_ANALYZER_DATA", Jobs.data().toString(), "Analiz sonuçları ve başka sunucuların SSH anahtarları (known_hosts). Değişince eski klasördeki analizler taşınmaz, listede görünmez"))
                .append(setting(form, "HEAP_ANALYZER_XMX", Jobs.xmx(), "Analiz JVM'inin heap'i (2g, 8g, 4096m); sonraki analizden itibaren"))
                .append(setting(form, "HEAP_ANALYZER_THREADS", String.valueOf(Jobs.readers()), "Paralel okuyucu thread sayısı; sonraki analizden itibaren"))
                .append(setting(form, "HEAP_ANALYZER_OPENCODE", Objects.requireNonNullElse(Ai.binary(), "bulunamadı"), "AI analizi için opencode programının tam yolu; verilmezse PATH ve ~/.local/bin aranır"))
                .append("</tbody></table></div><div class=\"acts\"><button type=\"submit\">Kaydet</button><a class=\"button secondary\" href=\"").append(ctx).append("/settings#ayarlar\">Vazgeç</a></div></form></section>");
        b.append(aiSettings(ctx, req, aiError, aiText));
        b.append("<section class=\"card\" id=\"sinirlar\"><h2>Sınırlar</h2><ul>")
                .append("<li>JDK 17+ HotSpot, sıkıştırılmamış <code>.hprof</code>.</li>")
                .append("<li>Tutulan bellek tahminidir (4 seviye örnekleme); tam retained size değildir.</li>")
                .append("<li>Bir nesneye birden çok yerden erişiliyorsa ilk bulunan sahip gösterilir.</li>")
                .append("<li>“Neden?” bölümü yalnızca bellekte hâlâ duran nesnelerden çıkar: çalışıp bitmiş ve silinmiş sorgu/servis çağrıları sayılamaz. Verinin hangi sorgudan geldiği tablo adı ile sınıf adı benzerliğinden tahmin edilir.</li>")
                .append("<li>Başka sunucudan alma SSH şifresiyle çalışır (scp). Sunucunun anahtarı ilk bağlantıda kaydedilir; sonra değişirse aktarım reddedilir.</li>")
                .append("<li>Kimlik doğrulama yok; uygulamaya yalnızca güvenilen ağdan erişilmeli.</li></ul></section>");
        return page(req, "/settings", "Uygulama Ayarları", b.toString(), 0);
    }

    /** opencode: the default model, chosen from what opencode lists, and its configuration as JSON. */
    private static String aiSettings(String ctx, HttpServletRequest req, String error, String textIn) {
        String chosen = Ai.model(), version = Ai.version();
        Map<String, List<String>> models = Ai.models();
        StringBuilder b = new StringBuilder("<section class=\"card\" id=\"ai\"><h2>AI (opencode)</h2><p class=\"muted\">Analiz sayfasındaki AI analizini opencode yazar; "
                + "modele analizin rakamları ve bulguları gider, dump dosyası gitmez. Değişiklikler hemen geçerlidir.</p>");
        if (error != null) b.append("<div class=\"error\">").append(esc(error)).append("</div>");
        else if (req.getParameter("ai") != null) b.append("<div class=\"saved\">AI ayarları kaydedildi.</div>");
        b.append("<p class=\"small\">").append(version != null ? "opencode <code>" + esc(version) + "</code> kurulu: <code>" + esc(Ai.binary()) + "</code>"
                : "<span class=\"tag bad\">opencode bulunamadı</span> Kurmak için: <code>npm install -g opencode-ai</code>, ya da yukarıda <code>HEAP_ANALYZER_OPENCODE</code> ile yolunu verin.").append("</p>");
        b.append("<form method=\"post\" action=\"").append(ctx).append("/settings/ai\" class=\"ai-form\"><label>Varsayılan model <select name=\"model\"><option value=\"\">")
                .append(chosen.isEmpty() ? "Seçilmedi" : "Yapılandırmadaki model (" + esc(chosen) + ")").append("</option>");
        for (Map.Entry<String, List<String>> g : models.entrySet()) {
            b.append("<optgroup label=\"").append(esc(g.getKey())).append("\">");
            for (String n : g.getValue()) b.append("<option value=\"").append(esc(n)).append("\"").append(n.equals(chosen) ? " selected" : "").append(">").append(esc(n)).append("</option>");
            b.append("</optgroup>");
        }
        b.append("</select></label><label>Yapılandırma (JSON) <textarea name=\"config\" rows=\"12\" spellcheck=\"false\">").append(esc(textIn != null ? textIn : Ai.configText())).append("</textarea></label>")
                .append("<p class=\"muted small\">Modeller bu sunucuda bağlı sağlayıcılarınkidir (<code>opencode auth login</code>). Seçilen model yapılandırmanın <code>model</code> anahtarına yazılır. ")
                .append("Yapılandırma her çalıştırmada <code>OPENCODE_CONFIG_CONTENT</code> ile verilir; eksik anahtarlar <code>OPENCODE_CONFIG</code> dosyasından ve <code>~/.config/opencode</code>'dan gelir. ")
                .append("Dosya: <code>").append(esc(Ai.file().toString())).append("</code></p>")
                .append("<div class=\"acts\"><button type=\"submit\">AI ayarlarını kaydet</button></div></form></section>");
        return b.toString();
    }

    /** One row: an input when the setting can be changed online (form == null: read-only), with where its value comes from. */
    private static String setting(Map<String, String> form, String k, String effective, String what) {
        boolean editable = Settings.EDITABLE.contains(k);
        String src = Settings.source(k);
        String from = switch (src) { case "file" -> "ayar dosyasından"; case "env" -> "ortam değişkeninden"; default -> "varsayılan"; };
        StringBuilder td = new StringBuilder();
        if (editable) {
            String saved = Settings.saved(k);
            String val = form != null && form.containsKey(k) ? form.get(k) : saved == null ? "" : saved;
            td.append("<input class=\"setting\" name=\"").append(esc(k)).append("\" value=\"").append(esc(val)).append("\" placeholder=\"").append(esc(effective))
                    .append("\" aria-label=\"").append(esc(k)).append("\" autocomplete=\"off\" spellcheck=\"false\">");
            td.append("<div class=\"small muted\">Geçerli: <code>").append(esc(effective)).append("</code> · ").append(from).append("</div>");
        } else {
            td.append("<code>").append(esc(effective)).append("</code><div class=\"small muted\">").append(from).append("</div>");
        }
        return "<tr><td><code>" + esc(k) + "</code></td><td>" + td + "</td><td class=\"muted hide-sm\">" + esc(what) + "</td></tr>";
    }

    private static String joinRoots() {
        StringBuilder b = new StringBuilder();
        for (Path r : Jobs.roots()) b.append(b.length() > 0 ? ":" : "").append(r);
        return b.toString();
    }

    // ---------------------------------------------------------------- one analysis

    private String analysis(HttpServletRequest req, String id) {
        String ctx = esc(req.getContextPath());
        Path dir = Jobs.dir(id);
        Map<String, Object> meta = Jobs.json(dir.resolve("meta.json"));
        Map<String, Object> pr = Jobs.json(dir.resolve("progress.json"));
        Map<String, Object> r = Jobs.json(dir.resolve("result.json"));
        String st = Jobs.state(id);
        boolean live = Jobs.active(id);
        String file = meta == null ? id : str(meta.get("file"));
        StringBuilder b = new StringBuilder();
        b.append("<a class=\"back\" href=\"").append(ctx).append("/analyses\">← Analizler</a>");
        b.append("<div class=\"titlebar\"><h1><code>").append(esc(file)).append("</code> ").append(stateTag(st)).append("</h1><div class=\"acts\">");
        if (r != null && !Boolean.TRUE.equals(r.get("partial"))) b.append("<a class=\"button secondary\" href=\"").append(ctx).append("/a/").append(esc(id)).append("/result.json\">JSON indir</a>");
        if (live) b.append("<form method=\"post\" action=\"").append(ctx).append("/a/").append(esc(id)).append("/stop\" data-confirm=\"Analiz durdurulsun mu?\"><button class=\"danger\">Durdur</button></form>");
        else b.append("<form method=\"post\" action=\"").append(ctx).append("/a/").append(esc(id)).append("/delete\" data-confirm=\"Bu analizin sonucu silinsin mi? Dump dosyası silinmez.\"><button class=\"ghost\">Sil</button></form>");
        b.append("</div></div>");
        Path where = meta == null ? null : Path.of(str(meta.get("path"))).getParent();
        if (meta != null) b.append("<p class=\"muted\">").append(bytes(num(meta.get("size")))).append(where == null ? "" : " · <code>" + esc(where.toString()) + "</code>").append(" · başlatıldı ")
                .append(TIME.format(Instant.ofEpochMilli(num(meta.get("created"))))).append(Boolean.TRUE.equals(meta.get("mask")) ? " · SQL ve URL değerleri gizli" : " · SQL ve URL değerleri açık").append("</p>");
        if (live) {
            double pct = pr == null ? 0 : dbl(pr.get("percent"));
            b.append("<section class=\"card\"><div class=\"row\"><strong>").append(esc(pr == null ? ("queued".equals(st) ? "Sırada bekliyor" : "Başlıyor") : str(pr.get("phase"))))
                    .append("</strong><span class=\"muted\">").append(pr == null ? "" : "Geçiş " + num(pr.get("pass")) + " · " + String.format(Locale.ROOT, "%.0f", dbl(pr.get("elapsed_s"))) + " sn")
                    .append(" · ").append(String.format(Locale.ROOT, "%%%.0f", pct)).append("</span></div>")
                    .append("<progress max=\"100\" value=\"").append(String.format(Locale.ROOT, "%.1f", pct)).append("\"></progress>")
                    .append("<p class=\"muted\">Her geçiş dosyanın tamamını okur. Sayfa 3 saniyede bir yenilenir; kapatabilirsiniz, analiz arka planda sürer.</p></section>");
        }
        if ("failed".equals(st)) b.append("<div class=\"error\">").append(esc(pr == null ? "Analiz başarısız." : str(pr.get("error")))).append("</div>");
        if ("interrupted".equals(st)) b.append("<div class=\"error\">Analiz yarıda kaldı (uygulama yeniden başlamış olabilir). Dosyayı yeniden analiz edin.</div>");
        if (r != null) b.append(result(r));
        if (r != null && !Boolean.TRUE.equals(r.get("partial"))) b.append(aiSection(ctx, req, id));
        return page(req, "/analyses", file, b.toString(), live ? 3 : Ai.running(id) ? -5 : 0);
    }

    /** The AI analysis: the chosen model reads the figures and findings of this analysis and answers; the answer is kept with it. */
    private static String aiSection(String ctx, HttpServletRequest req, String id) {
        String model = Ai.model(), base = ctx + "/a/" + esc(id);
        Map<String, Object> op = Ai.opinion(id);
        StringBuilder b = new StringBuilder("<h2 id=\"ai\">AI analizi</h2><section class=\"card ai\">");
        if (req.getParameter("ai_hata") != null) b.append("<div class=\"error\">").append(esc(req.getParameter("ai_hata"))).append("</div>");
        if (Ai.running(id)) {
            b.append("<div class=\"row\"><span><span class=\"spin\" aria-hidden=\"true\"></span> <code>").append(esc(Ai.runningModel(id)))
                    .append("</code> analizi okuyor. Bu birkaç dakika sürebilir; sayfa 5 saniyede bir yenilenir.</span><form method=\"post\" action=\"").append(base)
                    .append("/ai-stop\"><button class=\"danger\">Durdur</button></form></div>");
        } else {
            if (Ai.failure(id) != null) b.append("<div class=\"error\">").append(esc(Ai.failure(id))).append("</div>");
            if (Ai.failureDetail(id) != null) b.append("<details class=\"sec\"><summary>opencode ne dedi?</summary><pre class=\"stack\">").append(esc(Ai.failureDetail(id))).append("</pre></details>");
            if (Ai.binary() == null) b.append("<p class=\"muted\">opencode bu sunucuda bulunamadı. <a href=\"").append(ctx).append("/settings#ai\">Uygulama Ayarları → AI</a></p>");
            else if (model.isEmpty()) b.append("<p class=\"muted\">Önce <a href=\"").append(ctx).append("/settings#ai\">Uygulama Ayarları → AI</a> bölümünden bir model seçin.</p>");
            else b.append("<form method=\"post\" action=\"").append(base).append("/ai\" class=\"ai-ask\">").append(modelSelect(model))
                    .append(privacyBox()).append("<button>").append(op == null ? "AI'a sor" : "Yeniden sor").append("</button></form>")
                    .append("<p class=\"muted small\">Modele yalnızca bu analizin rakamları ve bulguları gider, dump dosyası gitmez. Gizlilik; IP, e-posta, kart, TC kimlik no, IBAN ve parolaları maskeler.</p>");
        }
        if (op != null) {
            b.append(answer(str(op.get("model")), num(op.get("created")), str(op.get("text"))));
            for (Map<String, Object> f : list(op.get("followups")))
                b.append("<div class=\"ai-q\"><span class=\"tag info\">Soru</span> ").append(esc(str(f.get("question")))).append("</div>")
                        .append(answer(str(f.get("model")), num(f.get("created")), str(f.get("answer"))));
            if (!Ai.running(id) && !model.isEmpty() && Ai.binary() != null)
                b.append("<form method=\"post\" action=\"").append(base).append("/ai-ask\" class=\"ai-follow\"><label>Ek soru <textarea name=\"question\" rows=\"3\" maxlength=\"2000\" required></textarea></label><div class=\"ai-ask\">")
                        .append(modelSelect(model)).append(privacyBox()).append("<button>Sor</button></div></form><p class=\"muted small\">Analiz ve önceki yanıtlar sorunuzla birlikte metin olarak gider.</p>");
            if (op.get("prompt") instanceof String asked && !asked.isEmpty())
                b.append("<details class=\"sec\"><summary>Modele gönderilen soru (").append(count(asked.length())).append(" karakter)</summary><pre class=\"stack\">").append(esc(asked)).append("</pre></details>");
        } else if (!model.isEmpty() && Ai.binary() != null) {
            Map<String, Object> r = Jobs.json(Jobs.dir(id).resolve("result.json"));
            if (r != null) {
                String p = Ai.prompt(r, true);
                b.append("<details class=\"sec\"><summary>Modele gidecek soru (").append(count(p.length())).append(" karakter, gizlilik açık)</summary><pre class=\"stack\">").append(esc(p)).append("</pre></details>");
            }
        }
        return b.append("</section>").toString();
    }

    private static String modelSelect(String def) {
        StringBuilder b = new StringBuilder("<label>Model <select name=\"model\"><option value=\"").append(esc(def)).append("\" selected>").append(esc(def)).append(" (varsayılan)</option>");
        for (Map.Entry<String, List<String>> g : Ai.models().entrySet()) {
            b.append("<optgroup label=\"").append(esc(g.getKey())).append("\">");
            for (String n : g.getValue()) if (!n.equals(def)) b.append("<option value=\"").append(esc(n)).append("\">").append(esc(n)).append("</option>");
            b.append("</optgroup>");
        }
        return b.append("</select></label>").toString();
    }

    private static String privacyBox() { return "<label class=\"check\"><input type=\"checkbox\" name=\"privacy\" value=\"1\" checked> Gizlilik</label>"; }

    private static String answer(String model, long created, String text) {
        return "<div class=\"ai-meta muted small\"><code>" + esc(model) + "</code> · " + (created > 0 ? TIME.format(Instant.ofEpochMilli(created)) : "") + "</div><div class=\"ai-answer\">" + md(text) + "</div>";
    }

    /** A small, safe subset of Markdown: headings, lists, code blocks, inline code and bold. Everything is escaped first. */
    static String md(String text) {
        StringBuilder b = new StringBuilder();
        String list = null;
        boolean code = false, para = false;
        for (String line : text.replace("\r", "").split("\n", -1)) {
            String t = line.strip();
            if (t.startsWith("```")) {
                if (list != null) { b.append("</").append(list).append(">"); list = null; }
                if (para) { b.append("</p>"); para = false; }
                b.append(code ? "</pre>" : "<pre class=\"sql\">");
                code = !code;
                continue;
            }
            if (code) { b.append(esc(line)).append('\n'); continue; }
            Matcher h = java.util.regex.Pattern.compile("^#{1,6}\\s+(.*)").matcher(t);
            Matcher ul = java.util.regex.Pattern.compile("^[-*+]\\s+(.*)").matcher(t);
            Matcher ol = java.util.regex.Pattern.compile("^\\d+[.)]\\s+(.*)").matcher(t);
            String kind = ul.matches() ? "ul" : ol.matches() ? "ol" : null;
            if (list != null && !list.equals(kind)) { b.append("</").append(list).append(">"); list = null; }
            if (t.isEmpty() || h.matches() || kind != null || t.matches("^[-*_]{3,}$")) { if (para) { b.append("</p>"); para = false; } }
            if (t.isEmpty() || t.matches("^[-*_]{3,}$")) continue;
            if (h.matches()) { b.append("<h4>").append(inline(h.group(1))).append("</h4>"); continue; }
            if (kind != null) {
                if (list == null) { b.append("<").append(kind).append(">"); list = kind; }
                b.append("<li>").append(inline((kind.equals("ul") ? ul : ol).group(1))).append("</li>");
                continue;
            }
            b.append(para ? "<br>" : "<p>").append(inline(t));
            para = true;
        }
        if (code) b.append("</pre>");
        if (list != null) b.append("</").append(list).append(">");
        if (para) b.append("</p>");
        return b.toString();
    }

    private static String inline(String s) {
        return esc(s).replaceAll("`([^`]+)`", "<code>$1</code>").replaceAll("\\*\\*([^*]+)\\*\\*", "<strong>$1</strong>");
    }

    private String result(Map<String, Object> r) {
        StringBuilder b = new StringBuilder();
        Map<String, Object> s = map(r.get("summary"));
        long heap = num(s.get("heap_bytes"));
        boolean partial = Boolean.TRUE.equals(r.get("partial"));
        List<Map<String, Object>> holders = list(r.get("holders"));
        List<Map<String, Object>> dom = list(r.get("dominant"));
        List<Map<String, Object>> objs = list(r.get("objects"));

        b.append("<nav class=\"subnav sticky\" aria-label=\"Sonuç bölümleri\"><a href=\"#ozet\">Özet</a>")
                .append(holders.isEmpty() ? "" : "<a href=\"#tutanlar\">Belleği tutanlar</a>")
                .append(dom.isEmpty() ? "" : "<a href=\"#siniflar\">Büyük sınıflar</a>")
                .append(objs.isEmpty() ? "" : "<a href=\"#nesneler\">Büyük nesneler</a>")
                .append("<a href=\"#histogram\">Histogram</a>").append(partial ? "" : "<a href=\"#notlar\">Notlar</a><a href=\"#ai\">AI analizi</a>").append("</nav>");

        b.append("<section class=\"stats\" id=\"ozet\">")
                .append(stat("Heap (yaklaşık)", bytes(heap))).append(stat("Nesne", count(num(s.get("objects")))))
                .append(stat("Sınıf", count(num(s.get("classes"))))).append(stat("Thread", count(num(s.get("threads")))))
                .append(partial ? "" : stat("Süre", String.format(Locale.ROOT, "%.0f sn · %d geçiş", dbl(s.get("seconds")), num(s.get("passes")))))
                .append(partial || s.get("peak_rss_bytes") == null ? "" : stat("Analiz belleği (en yüksek)", bytes(num(s.get("peak_rss_bytes")))))
                .append("</section>");
        if (partial) b.append("<p class=\"muted\">İlk geçişin sonucu. Belleği tutan thread'ler sonraki geçişlerde bulunacak.</p>");

        if (!holders.isEmpty()) {
            b.append("<h2 id=\"tutanlar\">Belleği en çok tutanlar</h2>");
            long attributed = num(s.get("attributed_bytes"));
            if (heap > 0) b.append("<p class=\"muted\">Heap'in ").append(String.format(Locale.ROOT, "%%%.0f", 100.0 * attributed / heap))
                    .append("'i bir thread'e veya statik alana bağlandı; kalan ~").append(bytes(Math.max(0, heap - attributed))).append(" küçük nesnelere dağılmış ya da sahibi belirlenemedi.</p>");
            int rank = 0;
            for (Map<String, Object> h : holders) {
                if (rank >= 5) break;
                rank++;
                double share = dbl(h.get("share"));
                Map<String, Object> th = map(h.get("thread"));
                String kind = switch (str(h.get("kind"))) { case "thread" -> "Thread"; case "static" -> "Statik alan"; default -> "Kök"; };
                b.append("<section class=\"card holder\"><div class=\"row\"><div><span class=\"rank\">").append(rank).append("</span><span class=\"tag\">").append(kind).append("</span> <strong class=\"hname\">")
                        .append(esc(str(h.get("name")))).append("</strong></div><div class=\"big\">~").append(bytes(num(h.get("bytes")))).append(" <span class=\"muted\">")
                        .append(String.format(Locale.ROOT, "%%%.1f", share * 100)).append("</span></div></div>")
                        .append("<progress max=\"1000\" value=\"").append(Math.round(share * 1000)).append("\"></progress>")
                        .append("<div class=\"secbar\"><button type=\"button\" class=\"link\" data-sec=\"open\">Tümünü aç</button><button type=\"button\" class=\"link\" data-sec=\"close\">Tümünü kapat</button></div>");
                Map<String, Object> cause = map(h.get("cause"));
                for (Map<String, Object> fl : list(cause.get("flows")))
                    b.append("<div class=\"flowline\"><span class=\"tag info\">").append(esc(fl.get("op") == null ? "SQL" : str(fl.get("op")))).append("</span> <code>").append(esc(str(fl.get("table"))))
                            .append("</code> · ").append(count(num(fl.get("count")))).append(" kayıt · bellekte ~").append(bytes(num(fl.get("bytes"))))
                            .append(fl.get("round_trips") == null ? "" : " · ~" + count(num(fl.get("round_trips"))) + " DB gidişi").append("</div>");
                Map<String, Object> batch = map(cause.get("batch"));
                if (!th.isEmpty() && (th.get("job") != null || th.get("step") != null || !batch.isEmpty())) {
                    b.append("<dl>");
                    if (th.get("job") != null) b.append("<dt>İş</dt><dd><code>").append(esc(str(th.get("job")))).append("</code></dd>");
                    if (th.get("step") != null) b.append("<dt>Step</dt><dd><code>").append(esc(str(th.get("step")))).append("</code></dd>");
                    if (!batch.isEmpty()) {
                        StringBuilder c = new StringBuilder();
                        batch.forEach((k, v) -> c.append(c.length() > 0 ? " · " : "").append(BATCH_LABELS.getOrDefault(k, k)).append(" ").append(count(num(v))));
                        b.append("<dt>Sayaçlar</dt><dd>").append(c).append("</dd>");
                    }
                    b.append("</dl>");
                }
                if (cause.isEmpty()) {
                    // a result written before the cause analysis existed
                    for (Map<String, Object> q : list(th.get("sql")))
                        b.append("<pre class=\"sql\">").append(esc(str(q.get("text")))).append("</pre><span class=\"muted\">").append(esc(str(q.get("where")))).append("</span>");
                } else {
                    b.append(why(cause));
                }
                List<Map<String, Object>> its = list(h.get("items"));
                List<Object> frames = th.isEmpty() ? List.of() : rawList(th.get("frames"));
                if (!its.isEmpty()) {
                    b.append(tree(h, its, frames, list(cause.get("data"))));
                    b.append("<details class=\"sec\"><summary>Teknik ayrıntı: nesneden köke zincirler (").append(its.size()).append(")</summary>");
                    for (Map<String, Object> it : its) b.append(item(it, str(h.get("name"))));
                    b.append("</details>");
                }
                if (!frames.isEmpty()) {
                    b.append("<details class=\"sec\"><summary>Thread stack (").append(frames.size()).append(" satır)</summary><pre class=\"stack\">");
                    for (Object f : frames) b.append("at ").append(esc(str(f))).append('\n');
                    b.append("</pre></details>");
                }
                b.append("</section>");
            }
        }

        if (!dom.isEmpty()) {
            b.append("<h2 id=\"siniflar\">En çok yer kaplayan sınıflar kimde?</h2><table><thead><tr><th>Sınıf</th><th class=\"num\">Adet</th><th class=\"num\">Boyut</th><th>Örnek nesnelerin sahibi</th></tr></thead><tbody>");
            for (Map<String, Object> d : dom) {
                Map<String, Integer> owners = new LinkedHashMap<>();
                for (Map<String, Object> sm : list(d.get("samples"))) owners.merge(str(sm.get("holder")), 1, Integer::sum);
                StringBuilder o = new StringBuilder();
                owners.forEach((k, v) -> o.append(o.length() > 0 ? ", " : "").append(esc(k)).append(" (").append(v).append(")"));
                b.append("<tr><td><code>").append(esc(str(d.get("class")))).append("</code></td><td class=\"num\">").append(count(num(d.get("count"))))
                        .append("</td><td class=\"num\">").append(bytes(num(d.get("bytes")))).append("</td><td>").append(o).append("</td></tr>");
            }
            b.append("</tbody></table>");
        }

        if (!objs.isEmpty()) {
            b.append("<h2 id=\"nesneler\">En büyük nesneler</h2><table><thead><tr><th>Sınıf</th><th class=\"num\">Kendi boyutu</th>").append(partial ? "" : "<th class=\"num\">Tuttuğu (tahmini)</th><th>Sahibi</th>").append("</tr></thead><tbody>");
            for (Map<String, Object> o : objs.subList(0, Math.min(15, objs.size()))) {
                b.append("<tr><td><code>").append(esc(str(o.get("class")))).append("</code></td><td class=\"num\">").append(bytes(num(o.get("shallow")))).append("</td>");
                if (!partial) b.append("<td class=\"num\">").append(o.get("estimate") == null ? "" : bytes(num(o.get("estimate")))).append("</td><td>").append(esc(str(o.get("holder")))).append("</td>");
                b.append("</tr>");
            }
            b.append("</tbody></table>");
        }

        b.append("<h2 id=\"histogram\">Sınıf histogramı</h2><table><thead><tr><th>Sınıf</th><th class=\"num\">Adet</th><th class=\"num\">Boyut</th><th class=\"num\">Pay</th></tr></thead><tbody>");
        for (Map<String, Object> c : list(r.get("classes"))) {
            long by = num(c.get("bytes"));
            b.append("<tr><td><code>").append(esc(str(c.get("name")))).append("</code></td><td class=\"num\">").append(count(num(c.get("count")))).append("</td><td class=\"num\">")
                    .append(bytes(by)).append("</td><td class=\"num\">").append(heap > 0 ? String.format(Locale.ROOT, "%%%.1f", 100.0 * by / heap) : "").append("</td></tr>");
        }
        b.append("</tbody></table>");
        if (!partial) {
            b.append("<h2 id=\"notlar\">Notlar</h2><ul class=\"notes\">");
            for (Object n : rawList(r.get("notes"))) b.append("<li>").append(esc(str(n))).append("</li>");
            b.append("</ul>");
        }
        return b.toString();
    }

    private static final Map<String, String> BATCH_LABELS = Map.of("readCount", "okunan", "writeCount", "yazılan", "commitCount", "commit",
            "filterCount", "elenen", "rollbackCount", "rollback", "readSkipCount", "okuma atlama", "processSkipCount", "işleme atlama", "writeSkipCount", "yazma atlama");

    /** Why the holder keeps so much: plain findings, the collections the memory sits in, and the queries and services near the thread. */
    private String why(Map<String, Object> c) {
        List<Object> find = rawList(c.get("findings")), story = rawList(c.get("story"));
        List<Map<String, Object>> data = list(c.get("data")), flows = list(c.get("flows"));
        List<Map<String, Object>> src = list(c.get("sources"));
        if (find.isEmpty() && data.isEmpty() && src.isEmpty() && story.isEmpty()) return "";
        StringBuilder b = new StringBuilder("<div class=\"why\">");
        if (!story.isEmpty()) {
            b.append("<details class=\"sec\" open><summary>Ne oluyor?</summary><ol class=\"findings story\">");
            for (Object f : story) b.append("<li>").append(esc(str(f)).replaceAll("`([^`]+)`", "<code>$1</code>")).append("</li>");
            b.append("</ol></details>");
        }
        if (!flows.isEmpty()) {
            b.append("<details class=\"sec\" open><summary>Veri akışı</summary><div class=\"scroll\"><table class=\"compact\"><thead><tr><th>Tablo</th><th>İşlem</th><th class=\"num\">Kayıt</th><th class=\"num\">Bellekte</th><th>SQL</th><th class=\"num\" title=\"Bu kayıtlar için veritabanına yaklaşık gidiş sayısı\">DB'ye gidiş</th></tr></thead><tbody>");
            for (Map<String, Object> fl : flows) {
                b.append("<tr><td><code>").append(esc(str(fl.get("table")))).append("</code><div class=\"muted small\">").append(esc(str(fl.get("how")))).append("</div></td><td><span class=\"tag\">")
                        .append(esc(fl.get("op") == null ? "?" : str(fl.get("op")))).append("</span></td><td class=\"num\">").append(count(num(fl.get("count")))).append("</td><td class=\"num\">~")
                        .append(bytes(num(fl.get("bytes")))).append("</td><td>").append(fl.get("sql") == null ? "" : "<pre class=\"sql\">" + esc(str(fl.get("sql"))) + "</pre>")
                        .append(fl.get("sequence") == null ? "" : "<div class=\"muted small\">Her kayıt için: <code>" + esc(str(fl.get("sequence"))) + "</code></div>")
                        .append("</td><td class=\"num\">").append(fl.get("round_trips") == null ? "" : "~" + count(num(fl.get("round_trips")))).append("</td></tr>");
            }
            b.append("</tbody></table></div>");
            for (Map<String, Object> fl : flows) {
                List<Map<String, Object>> st = list(fl.get("statements"));
                if (st.isEmpty()) continue;
                b.append("<p class=\"muted small\">Hibernate'in <code>").append(esc(str(fl.get("table"))))
                        .append("</code> için hazır tuttuğu SQL'ler (").append(st.size()).append("). Bunlar bellekte çalışmış sorgu olarak değil, eşleme olarak duruyor; ")
                        .append("tutulan kayıtlar için hangisinin kaç kez çalışacağı aşağıda.</p>")
                        .append("<div class=\"scroll\"><table class=\"compact\"><thead><tr><th>Ne zaman çalışır</th><th>SQL</th><th class=\"num\" title=\"Bellekte tutulan kayıtlar flush edilince bu SQL'in yaklaşık çalışma sayısı\">Bu kayıtlar için</th></tr></thead><tbody>");
                for (Map<String, Object> s : st) {
                    b.append("<tr><td>").append(esc(str(s.get("role"))));
                    if (s.get("field") != null) b.append("<div class=\"muted small\">").append(esc(str(s.get("field")))).append("</div>");
                    b.append("</td><td><pre class=\"sql\">").append(esc(str(s.get("sql")))).append("</pre></td><td class=\"num\">")
                            .append(s.get("runs") == null ? "<span class=\"muted\">gerekirse</span>" : "~" + count(num(s.get("runs"))) + " kez").append("</td></tr>");
                }
                b.append("</tbody></table></div>");
            }
            b.append("</details>");
        }
        if (!find.isEmpty()) {
            b.append("<details class=\"sec\" open><summary>").append(story.isEmpty() ? "Neden?" : "Diğer bulgular").append("</summary><ul class=\"findings\">");
            for (Object f : find) b.append("<li>").append(esc(str(f)).replaceAll("`([^`]+)`", "<code>$1</code>")).append("</li>");
            b.append("</ul></details>");
        }
        if (!data.isEmpty()) {
            b.append("<details class=\"sec\" open><summary>Bellekteki veri</summary><div class=\"scroll\"><table class=\"compact\"><thead><tr><th>Nerede</th><th>Yapı</th><th>Eleman</th><th class=\"num\">Adet</th><th class=\"num\">Boyut</th><th class=\"num\">Eleman başı</th></tr></thead><tbody>");
            for (Map<String, Object> d : data) {
                String shape = Causes.simple(str(d.get("collection")));
                if (d.get("lists") != null) shape = Causes.simple(str(d.get("lists_class"))) + " içinde " + count(num(d.get("lists"))) + " × " + shape;
                b.append("<tr><td>").append(esc(str(d.get("where")))).append("</td><td><code>").append(esc(shape)).append("</code></td><td><code>")
                        .append(esc(d.get("element") == null ? "?" : Causes.simple(str(d.get("element"))))).append("</code></td><td class=\"num\">")
                        .append(d.get("count") == null ? "?" : count(num(d.get("count")))).append("</td><td class=\"num\">~").append(bytes(num(d.get("bytes"))))
                        .append("</td><td class=\"num\">").append(d.get("per_element") == null ? "" : "~" + bytes(num(d.get("per_element")))).append("</td></tr>");
            }
            b.append("</tbody></table></div></details>");
        }
        if (!src.isEmpty()) {
            b.append("<details class=\"sec\" open><summary>Veri kaynakları</summary><div class=\"scroll\"><table class=\"compact\"><thead><tr><th>Tür</th><th>Sorgu / adres</th><th class=\"num\" title=\"Bu sorgu ya da çağrıya ait, bellekte hâlâ duran statement, result set, yanıt ya da metin sayısı\">Bellekte</th>")
                    .append("<th class=\"num\">fetchSize</th><th class=\"num\" title=\"Bu kaynaktan geldiği düşünülen veri: satır sayısı ve boyutu\">Veri</th><th class=\"num\" title=\"Satır sayısı / fetchSize: veritabanına yaklaşık gidiş sayısı\">DB'ye gidiş</th></tr></thead><tbody>");
            for (Map<String, Object> d : src) {
                String kind = str(d.get("kind"));
                b.append("<tr><td><span class=\"tag\">").append(esc(kind)).append("</span></td><td>");
                if (kind.equals("SQL")) b.append("<pre class=\"sql\">").append(esc(str(d.get("text")))).append("</pre>");
                else b.append("<code class=\"addr\">").append(esc(str(d.get("text")))).append("</code>");
                if (d.get("mapping") != null) b.append("<div class=\"small\">Hibernate eşlemesi, çalışmış sorgu değil: ").append(esc(str(d.get("mapping")))).append("</div>");
                if (d.get("where") != null) b.append("<div class=\"muted small\">").append(esc(str(d.get("where")))).append("</div>");
                long rows = num(d.get("data_rows")) > 0 ? num(d.get("data_rows")) : num(d.get("rows"));
                String amount = rows > 0 ? count(rows) + " satır" : "";
                if (d.get("data_bytes") != null) amount += " · ~" + bytes(num(d.get("data_bytes")));
                else if (d.get("body_bytes") != null) amount += (amount.isEmpty() ? "" : " · ") + "~" + bytes(num(d.get("body_bytes"))) + " gövde";
                else if (d.get("bytes") != null) amount += "~" + bytes(num(d.get("bytes")));
                long n = num(d.get("in_memory"));
                b.append("</td><td class=\"num\"").append(n > 0 ? " title=\"" + esc(parts(d)) + "\"" : "").append(">").append(n > 0 ? count(n) + " kez" : "").append("</td><td class=\"num\">")
                        .append(d.get("fetch_size") == null ? "" : count(num(d.get("fetch_size")))).append("</td><td class=\"num\">").append(amount)
                        .append("</td><td class=\"num\">").append(d.get("round_trips") == null ? "" : "~" + count(num(d.get("round_trips")))).append("</td></tr>");
            }
            b.append("</tbody></table></div></details>");
        }
        return b.append("</div>").toString();
    }

    private static String parts(Map<String, Object> d) {
        List<String> p = new ArrayList<>();
        if (num(d.get("statements")) > 0) p.add(num(d.get("statements")) + " statement");
        if (num(d.get("result_sets")) > 0) p.add(num(d.get("result_sets")) + " result set");
        if (num(d.get("queries")) > 0) p.add(num(d.get("queries")) + " sorgu nesnesi");
        if (num(d.get("responses")) > 0) p.add(num(d.get("responses")) + " yanıt");
        if (num(d.get("copies")) > 0) p.add(num(d.get("copies")) + " ayrı metin");
        return String.join(", ", p);
    }

    // ---------------------------------------------------------------- how the memory hangs together: the thread's stack as a tree

    /**
     * The holder's objects as a tree: the thread, the frames of its stack that hold something (outermost first, each one called by the one
     * above it), and under each frame what it keeps, in plain words, with its size and element count.
     */
    private String tree(Map<String, Object> h, List<Map<String, Object>> its, List<Object> frameList, List<Map<String, Object>> data) {
        List<String> frames = new ArrayList<>();
        for (Object o : frameList) frames.add(str(o));
        long total = Math.max(1, num(h.get("bytes")));
        TreeMap<Integer, List<Map<String, Object>>> byFrame = new TreeMap<>(Comparator.reverseOrder());
        List<Map<String, Object>> loose = new ArrayList<>();
        for (Map<String, Object> it : its) {
            String root = str(it.get("root"));
            int i = root.startsWith(Causes.LOCAL) ? frames.indexOf(root.substring(Causes.LOCAL.length())) : -1;
            if (i >= 0) byFrame.computeIfAbsent(i, k -> new ArrayList<>()).add(it); else loose.add(it);
        }
        StringBuilder b = new StringBuilder("<details class=\"sec tree-wrap\" open><summary>Bellek nasıl bağlı?</summary><div class=\"tree\"><div class=\"tnode holder\">")
                .append(esc(str(h.get("name")))).append(" <span class=\"muted\">~").append(bytes(num(h.get("bytes")))).append("</span></div><ul>");
        // an object that is a collection's own array has no element class on its chain: take it from the collection's row
        for (Map<String, Object> it : its) {
            if (it.get("element") != null || it.get("count") == null) continue;
            for (Map<String, Object> d : data) if (num(d.get("count")) == num(it.get("count")) && d.get("element") != null) { it.put("element", d.get("element")); break; }
        }
        for (Map<String, Object> it : loose) b.append(leaf(it, null, total));
        List<Integer> idx = new ArrayList<>(byFrame.keySet());
        int open = 0;
        for (int k = 0; k < idx.size(); k++) {
            int i = idx.get(k);
            b.append("<li>");
            if (k > 0) {
                // the calls between the previous frame and this one
                List<String> between = new ArrayList<>();
                for (int j = idx.get(k - 1) - 1; j > i; j--) if (!frames.get(j).contains("$Proxy") && !frames.get(j).startsWith("jdk.internal.reflect")) between.add(Causes.shortCall(frames.get(j)));
                b.append("<div class=\"tvia\">").append(between.isEmpty() ? "çağırdı" : "çağırdı: " + esc(String.join(" → ", between))).append("</div>");
            }
            String fr = frames.get(i);
            boolean app = !Causes.framework(fr);
            b.append("<div class=\"tnode frame").append(app ? " app" : "").append("\"><code>").append(esc(Causes.method(fr))).append("</code> <span class=\"muted small\">")
                    .append(esc(Causes.lineOf(fr))).append(app ? " · uygulama kodu" : "").append("</span></div><ul>");
            for (Map<String, Object> it : byFrame.get(i)) b.append(leaf(it, fr, total));
            open++;
        }
        for (int k = 0; k < open; k++) b.append("</ul></li>");
        b.append("</ul></div>");
        // structures that point at the same records
        Map<Long, Integer> sizes = new HashMap<>();
        for (Map<String, Object> it : its) if (num(it.get("count")) >= 10_000) sizes.merge(num(it.get("count")) / 10_000, 1, Integer::sum);
        int same = sizes.values().stream().mapToInt(Integer::intValue).max().orElse(0);
        if (same >= 2) b.append("<p class=\"muted small\">").append(same).append(" yapı aynı sayıda kaydı gösteriyor: kayıtların kendisi bellekte bir kez var, ama her yapı onları ayrıca tutuyor; hiçbiri bırakılmadan bu bellek boşalmaz.</p>");
        return b.append("</details>").toString();
    }

    private String leaf(Map<String, Object> it, String frame, long total) {
        String chain = str(it.get("chain_text"));
        long est = it.get("estimate") == null ? 0 : num(it.get("estimate"));
        StringBuilder b = new StringBuilder("<li class=\"leaf\"><div class=\"tnode data\"><div class=\"trow\"><strong>").append(esc(label(it, frame))).append("</strong><span>")
                .append(est > 0 ? "~" + bytes(est) : "örnek").append("</span></div>");
        if (est > 0) b.append("<meter min=\"0\" max=\"").append(total).append("\" value=\"").append(Math.min(est, total)).append("\"></meter>");
        StringBuilder what = new StringBuilder();
        if (it.get("count") != null) what.append(count(num(it.get("count")))).append(" ").append(it.get("element") == null ? "eleman" : Causes.simple(str(it.get("element"))))
                .append(" · ").append(Causes.simple(str(it.get("collection"))));
        else what.append(Causes.simple(str(it.get("class"))));
        b.append("<div class=\"muted small\">").append(esc(what.toString())).append("</div>");
        StringBuilder path = new StringBuilder();
        for (String part : chain.split(" → ")) {
            String cls = part, field = "";
            Matcher m = FIELD.matcher(part);
            if (m.matches()) { cls = m.group(1); field = m.group(2); }
            path.append(path.length() > 0 ? " → " : "").append(Causes.simple(cls)).append(field.isEmpty() ? "" : "." + field);
        }
        if (chain.contains(" → ")) b.append("<div class=\"tpath\"><code>").append(esc(path.toString())).append("</code></div>");
        b.append("</div></li>");
        return b.toString();
    }

    private static final java.util.regex.Pattern FIELD = java.util.regex.Pattern.compile("(.*?[A-Za-z0-9_$\\]]+)\\.([a-z_$][A-Za-z0-9_$]*|\\[[0-9…]*\\]|[a-z]+ × [0-9.]+)");

    /** What an object on a chain is, in plain words: Hibernate's session maps, a temporary array of a flush, the code's own list. */
    private static String label(Map<String, Object> it, String frame) {
        String c = str(it.get("chain_text")), coll = Causes.simple(str(it.get("collection")));
        if (c.contains("entityEntries")) return "Hibernate oturumu: entity durum kayıtları (EntityEntry)";
        if (c.contains("entitiesByKey")) return "Hibernate oturumu: id → entity önbelleği (1. seviye önbellek)";
        if (c.contains("collectionEntries") || c.contains("collectionsByKey")) return "Hibernate oturumu: koleksiyon kayıtları";
        if (c.contains("proxiesByKey")) return "Hibernate oturumu: proxy nesneleri";
        if (c.contains("ActionQueue.insertions")) return "Hibernate: bekleyen INSERT işlemleri";
        if (c.contains("ActionQueue.updates")) return "Hibernate: bekleyen UPDATE işlemleri";
        if (c.contains("ActionQueue.deletions")) return "Hibernate: bekleyen DELETE işlemleri";
        boolean local = frame != null, app = local && !Causes.framework(frame);
        if (!c.contains(" → ") && c.endsWith("[]")) return local && frame.contains("Flush") ? "Flush sırasında alınan geçici kopya (" + Causes.simple(c) + ")" : "Geçici dizi (" + Causes.simple(c) + ")";
        if (app && it.get("collection") != null) return "Kodun kendi " + (coll.endsWith("Map") ? "map'i" : coll.endsWith("Set") ? "küme'si" : "listesi") + " (" + coll + ", yerel değişken)";
        if (it.get("collection") != null) return coll + (local ? " (yerel değişken)" : "");
        return Causes.simple(str(it.get("class"))) + (local ? " (yerel değişken)" : "");
    }

    /** One object and its way to the root; the root line is left out when it only repeats the holder's name. */
    private String item(Map<String, Object> it, String holder) {
        StringBuilder b = new StringBuilder("<div class=\"chain\"><div class=\"row\"><span>");
        long n = num(it.get("samples"));
        b.append(Boolean.TRUE.equals(it.get("sample")) ? (n > 1 ? n + " örnek nesne " : "Örnek nesne ") : n > 1 ? n + " nesne " : "").append("<code>").append(esc(str(it.get("class")))).append("</code></span><span class=\"muted\">");
        if (it.get("estimate") != null) b.append("tuttuğu ~").append(bytes(num(it.get("estimate")))).append(" · kendi ").append(bytes(num(it.get("shallow"))));
        b.append("</span></div>");
        String root = str(it.get("root"));
        if (!root.isEmpty() && !(!holder.isEmpty() && root.endsWith(holder))) b.append("<div class=\"root\">").append(esc(root)).append("</div>");
        b.append("<ol>");
        for (Map<String, Object> l : list(it.get("chain"))) {
            String via = str(l.get("via"));
            if (n > 1) via = via.replaceAll("\\[[0-9]+\\]", "[…]");
            b.append("<li><code>").append(esc(str(l.get("class")))).append("</code>");
            if (!via.isEmpty()) b.append(" <span class=\"via\">.").append(esc(via)).append("</span>");
            b.append("</li>");
        }
        return b.append("</ol></div>").toString();
    }

    // ---------------------------------------------------------------- helpers

    private static String stat(String k, String v) { return "<div><span class=\"muted\">" + esc(k) + "</span><strong>" + esc(v) + "</strong></div>"; }

    private static String stateTag(String st) {
        return switch (st) {
            case "queued" -> "<span class=\"tag\">Sırada</span>";
            case "running" -> "<span class=\"tag info\">Çalışıyor</span>";
            case "done" -> "<span class=\"tag ok\">Bitti</span>";
            case "failed" -> "<span class=\"tag bad\">Başarısız</span>";
            case "stopped" -> "<span class=\"tag warn\">Durduruldu</span>";
            default -> "<span class=\"tag warn\">Yarıda kaldı</span>";
        };
    }

    static String bytes(long n) { return Fmt.bytes(n); }

    static String count(long n) { return Fmt.count(n); }

    static String esc(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            switch (c) {
                case '<' -> b.append("&lt;"); case '>' -> b.append("&gt;"); case '&' -> b.append("&amp;");
                case '"' -> b.append("&quot;"); case '\'' -> b.append("&#39;");
                default -> b.append(c);
            }
        }
        return b.toString();
    }

    private static String str(Object o) { return o == null ? "" : o.toString(); }
    private static long num(Object o) { return o instanceof Number n ? n.longValue() : 0; }
    private static double dbl(Object o) { return o instanceof Number n ? n.doubleValue() : 0; }
    @SuppressWarnings("unchecked") private static Map<String, Object> map(Object o) { return o instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of(); }
    @SuppressWarnings("unchecked") private static List<Object> rawList(Object o) { return o instanceof List<?> l ? (List<Object>) l : List.of(); }

    private static List<Map<String, Object>> list(Object o) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object x : rawList(o)) if (x instanceof Map<?, ?>) out.add(map(x));
        return out;
    }
}
