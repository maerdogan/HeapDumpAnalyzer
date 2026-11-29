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

/** Pages: dumps (inbox), upload, server files, analyses, help, one analysis; actions start, stop, delete and the chunked upload. */
@WebServlet(urlPatterns = {"", "/analyze", "/a/*", "/upload/*", "/browse", "/analyses", "/help", "/inbox/delete"})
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
    private static final String I_HOME = "M3 11l9-7 9 7M5 10v10h14V10";
    private static final String I_UPLOAD = "M12 15V4M7 9l5-5 5 5M4 20h16";
    private static final String I_FOLDER = "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z";
    private static final String I_LIST = "M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01";
    private static final String I_HELP = "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6V14M12 17h.01";
    private static final String I_FILE = "M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8zM14 3v5h5";

    // ---------------------------------------------------------------- routing

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
        headers(res);
        req.setCharacterEncoding("UTF-8");
        String path = path(req);
        switch (path) {
            case "", "/" -> { html(res, index(req)); return; }
            case "/upload" -> { html(res, upload(req)); return; }
            case "/browse" -> { html(res, browse(req)); return; }
            case "/analyses" -> { html(res, analyses(req)); return; }
            case "/help" -> { html(res, help(req)); return; }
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
            case "/upload/cancel" -> {
                Uploads.cancel(req.getParameter("name"), longParam(req, "size"));
                if (req.getParameter("form") != null) res.sendRedirect(ctx + "/upload");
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
                    case "delete" -> { Jobs.delete(parts[0]); res.sendRedirect(ctx + "/analyses"); return; }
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
        nav.append(navItem(ctx, "/", I_HOME, "Dump'lar", active, ""));
        nav.append(navItem(ctx, "/upload", I_UPLOAD, "Yükle", active, ""));
        nav.append(navItem(ctx, "/browse", I_FOLDER, "Sunucuda bul", active, ""));
        nav.append(navItem(ctx, "/analyses", I_LIST, "Analizler", active, running > 0 ? "<span class=\"badge\">" + running + "</span>" : ""));
        nav.append(navItem(ctx, "/help", I_HELP, "Yardım", active, ""));
        return "<!doctype html><html lang=\"tr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + (refresh > 0 ? "<meta http-equiv=\"refresh\" content=\"" + refresh + "\">" : "")
                + "<title>" + esc(title) + " · Heap Analyzer</title><link rel=\"stylesheet\" href=\"" + ctx + "/static/app.css?v=" + ASSETS + "\">"
                + "<script src=\"" + ctx + "/static/app.js?v=" + ASSETS + "\" defer></script></head><body data-ctx=\"" + ctx + "\">"
                + "<header><div class=\"bar\"><a class=\"brand\" href=\"" + ctx + "/\"><span class=\"logo\">H</span>Heap Analyzer</a>"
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

    // ---------------------------------------------------------------- dumps (home)

    private String index(HttpServletRequest req) throws IOException {
        String ctx = esc(req.getContextPath());
        StringBuilder b = new StringBuilder();
        b.append("<h1>Dump'lar</h1><p class=\"muted\">Gelen kutusundaki .hprof dosyaları. Analiz, belleği hangi thread'in, işin ve SQL'in tuttuğunu birkaç dakikada bulur.</p>");

        for (String id : Jobs.ids()) {
            if (!Jobs.active(id)) continue;
            Map<String, Object> meta = Jobs.json(Jobs.dir(id).resolve("meta.json"));
            Map<String, Object> pr = Jobs.json(Jobs.dir(id).resolve("progress.json"));
            double pct = pr == null ? 0 : dbl(pr.get("percent"));
            b.append("<a class=\"card live\" href=\"").append(ctx).append("/a/").append(esc(id)).append("\"><div class=\"row\"><span><span class=\"tag info\">Çalışıyor</span> <code>")
                    .append(esc(meta == null ? id : str(meta.get("file")))).append("</code></span><span class=\"muted\">")
                    .append(esc(pr == null ? "Başlıyor" : str(pr.get("phase")))).append(" · ").append(String.format(Locale.ROOT, "%%%.0f", pct)).append("</span></div>")
                    .append("<progress max=\"100\" value=\"").append(String.format(Locale.ROOT, "%.1f", pct)).append("\"></progress></a>");
        }

        List<Jobs.Dump> dumps = Jobs.dumps();
        long free = Uploads.free();
        b.append("<div class=\"section-head\"><span class=\"muted\"><code>").append(esc(Jobs.inbox().toString())).append("</code>")
                .append(free >= 0 ? " · boş alan " + bytes(free) : "").append("</span>").append(dumps.isEmpty() ? "" : maskOption()).append("</div>");
        if (dumps.isEmpty()) {
            b.append("<div class=\"empty\">").append(icon(I_FILE)).append("<div><strong>Gelen kutusu boş.</strong><br><span class=\"muted\">")
                    .append("Dosyayı <em>Yükle</em> menüsünden gönderin, <em>Sunucuda bul</em> ile seçin ya da <a href=\"").append(ctx).append("/help#kopyala\">scp ile kopyalayın</a>.</span></div></div>");
        } else {
            b.append("<table class=\"list\"><thead><tr><th>Dosya</th><th class=\"num\">Boyut</th><th class=\"hide-sm\">Geliş</th><th></th></tr></thead><tbody>");
            for (Jobs.Dump d : dumps) {
                b.append("<tr><td><code>").append(esc(d.name())).append("</code>").append(d.settling() ? " <span class=\"tag warn\">kopyalanıyor olabilir</span>" : "").append("</td><td class=\"num\">")
                        .append(bytes(d.size())).append("</td><td class=\"hide-sm\">").append(TIME.format(Instant.ofEpochMilli(d.arrived()))).append(expires(Jobs.dumpExpires(d.arrived()))).append("</td><td><div class=\"acts\">")
                        .append(analyzeForm(ctx, "file", d.name()))
                        .append("<form method=\"post\" action=\"").append(ctx).append("/inbox/delete\" data-confirm=\"").append(esc(d.name())).append(" gelen kutusundan silinsin mi? Bu geri alınamaz.\">")
                        .append("<input type=\"hidden\" name=\"file\" value=\"").append(esc(d.name())).append("\"><button class=\"ghost\" title=\"Dosyayı sil\">Sil</button></form>")
                        .append("</div></td></tr>");
            }
            b.append("</tbody></table>");
        }
        return page(req, "/", "Dump'lar", b.toString(), Jobs.activeCount() > 0 ? 5 : 0);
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

    // ---------------------------------------------------------------- upload

    private String upload(HttpServletRequest req) throws IOException {
        String ctx = esc(req.getContextPath());
        long free = Uploads.free();
        StringBuilder b = new StringBuilder();
        b.append("<h1>Bilgisayardan yükle</h1><p class=\"muted\">Dosya gelen kutusuna gider").append(free >= 0 ? " (boş alan " + bytes(free) + ")" : "")
                .append(". Bağlantı koparsa aynı dosyayı yeniden seçin; kaldığı yerden devam eder.</p>");
        b.append("<section class=\"card\" id=\"upload\">")
                .append("<label class=\"drop\" id=\"drop\"><input type=\"file\" id=\"file\">").append(icon(I_UPLOAD))
                .append("<strong id=\"dropTitle\">.hprof dosyasını buraya sürükleyin</strong><span class=\"muted\" id=\"dropSub\">ya da seçmek için tıklayın · JDK 17+, sıkıştırılmamış</span></label>")
                .append("<div class=\"opts\"><label class=\"check\"><input type=\"checkbox\" id=\"auto\" checked> Yükleme bitince analizi başlat</label>")
                .append("<label class=\"check\"><input type=\"checkbox\" id=\"mask\" checked> SQL ve URL değerlerini gizle</label>")
                .append("<button id=\"go\" disabled>Yüklemeyi başlat</button></div>")
                .append("<div id=\"prog\" hidden><progress id=\"bar\" max=\"1000\" value=\"0\"></progress><div class=\"row\"><span id=\"ptext\"></span><span class=\"muted\" id=\"pspeed\"></span></div>")
                .append("<div class=\"opts\"><button id=\"pause\" class=\"secondary\">Duraklat</button><button id=\"cancel\" class=\"ghost\">İptal et</button></div></div>")
                .append("<div id=\"msg\" role=\"status\"></div></section>");

        List<Uploads.Partial> ps = Uploads.partials();
        if (!ps.isEmpty()) {
            b.append("<h2>Yarım kalan yüklemeler</h2><table class=\"list\"><thead><tr><th>Dosya</th><th class=\"num\">Gelen</th><th class=\"hide-sm\">Son parça</th><th></th></tr></thead><tbody>");
            for (Uploads.Partial p : ps) {
                b.append("<tr><td><code>").append(esc(p.name())).append("</code><progress max=\"1000\" value=\"").append(p.size() > 0 ? 1000 * p.done() / p.size() : 0).append("\"></progress></td><td class=\"num\">")
                        .append(bytes(p.done())).append(" / ").append(bytes(p.size())).append("</td><td class=\"hide-sm\">").append(TIME.format(Instant.ofEpochMilli(p.modified()))).append("</td><td>")
                        .append("<form method=\"post\" action=\"").append(ctx).append("/upload/cancel\" class=\"inline\" data-confirm=\"Yarım kalan yükleme silinsin mi?\">")
                        .append("<input type=\"hidden\" name=\"form\" value=\"1\"><input type=\"hidden\" name=\"name\" value=\"").append(esc(p.name())).append("\">")
                        .append("<input type=\"hidden\" name=\"size\" value=\"").append(p.size()).append("\"><button class=\"ghost\">Sil</button></form></td></tr>");
            }
            b.append("</tbody></table>");
        }
        return page(req, "/upload", "Yükle", b.toString(), 0);
    }

    // ---------------------------------------------------------------- server files

    private String browse(HttpServletRequest req) {
        String ctx = esc(req.getContextPath());
        List<Path> roots = Jobs.roots();
        String asked = req.getParameter("dir");
        Path dir = asked == null || asked.isBlank() ? null : Jobs.serverDir(asked);
        StringBuilder b = new StringBuilder();
        b.append("<h1>Sunucudaki dosyalar</h1><p class=\"muted\">Analiz dosyayı olduğu yerden okur; taşımaz, kopyalamaz.</p>");
        b.append("<form method=\"get\" action=\"").append(ctx).append("/browse\" class=\"pathbar\"><input type=\"text\" name=\"dir\" aria-label=\"Klasör yolu\" placeholder=\"Klasör yolunu yapıştırın, örn. ")
                .append(esc(roots.get(0).toString())).append("\" value=\"").append(esc(dir == null && asked != null ? asked : "")).append("\" spellcheck=\"false\" autocomplete=\"off\"><button class=\"secondary\">Git</button></form>");
        if (asked != null && !asked.isBlank() && dir == null)
            b.append("<div class=\"error\">Bu klasör açılamıyor: yok, izin verilen klasörlerin dışında ya da root'a ait.</div>");

        if (dir == null) {
            b.append("<h2>İzin verilen klasörler</h2><table class=\"list\"><tbody>");
            for (Path r : roots) {
                boolean ok = Jobs.serverDir(r.toString()) != null;
                String why = !Files.isDirectory(r) ? "yok" : "root'a ait, açılamaz";
                b.append("<tr><td>").append(ok ? "<a class=\"entry\" href=\"" + ctx + "/browse?dir=" + url(r.toString()) + "\">" : "<span class=\"entry muted\">").append(icon(I_FOLDER))
                        .append("<code>").append(esc(r.toString())).append("</code>").append(ok ? "</a>" : " <span class=\"tag\">" + why + "</span></span>").append("</td></tr>");
            }
            b.append("</tbody></table>");
            return page(req, "/browse", "Sunucuda bul", b.toString(), 0);
        }

        Path root = Jobs.rootOf(dir);
        b.append("<div class=\"section-head\"><nav class=\"crumbs path\" aria-label=\"Klasör\"><a href=\"").append(ctx).append("/browse\">Klasörler</a>");
        Path cur = root;
        b.append("<span class=\"sep\">›</span><a href=\"").append(ctx).append("/browse?dir=").append(url(root.toString())).append("\"><code>").append(esc(root.toString())).append("</code></a>");
        for (Path seg : root.relativize(dir)) {
            if (seg.toString().isEmpty()) continue;
            cur = cur.resolve(seg);
            b.append("<span class=\"sep\">/</span><a href=\"").append(ctx).append("/browse?dir=").append(url(cur.toString())).append("\"><code>").append(esc(seg.toString())).append("</code></a>");
        }
        List<Jobs.Entry> entries = Jobs.list(dir);
        boolean anyDump = entries.stream().anyMatch(e -> !e.dir() && e.name().toLowerCase(Locale.ROOT).endsWith(".hprof"));
        b.append("</nav>").append(anyDump ? maskOption() : "").append("</div>");
        b.append("<table class=\"list\"><thead><tr><th>Ad</th><th class=\"num\">Boyut</th><th class=\"hide-sm\">Değiştirilme</th><th></th></tr></thead><tbody>");
        if (!dir.equals(root) && dir.getParent() != null)
            b.append("<tr><td colspan=\"4\"><a class=\"entry\" href=\"").append(ctx).append("/browse?dir=").append(url(dir.getParent().toString())).append("\">").append(icon(I_FOLDER)).append("..</a></td></tr>");
        int files = 0;
        for (Jobs.Entry e : entries) {
            if (e.dir() && e.locked()) {
                b.append("<tr><td colspan=\"4\"><span class=\"entry muted\" title=\"root'a ait klasörler açılmaz\">").append(icon(I_FOLDER)).append(esc(e.name()))
                        .append(" <span class=\"tag\">root</span></span></td></tr>");
                continue;
            }
            if (e.dir()) {
                b.append("<tr><td colspan=\"4\"><a class=\"entry\" href=\"").append(ctx).append("/browse?dir=").append(url(e.path().toString())).append("\">").append(icon(I_FOLDER))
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
        return page(req, "/browse", "Sunucuda bul", b.toString(), 0);
    }

    private static String url(String s) { return URLEncoder.encode(s, StandardCharsets.UTF_8); }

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

    // ---------------------------------------------------------------- help

    private String help(HttpServletRequest req) {
        String in = Jobs.inbox().toString();
        long free = Uploads.free();
        StringBuilder b = new StringBuilder("<h1>Yardım</h1>");
        b.append("<nav class=\"subnav\"><a href=\"#kopyala\">scp ile kopyalama</a><a href=\"#otomatik\">OOM'da otomatik dump</a><a href=\"#ayarlar\">Ayarlar</a><a href=\"#sinirlar\">Sınırlar</a></nav>");
        b.append("<section class=\"card\" id=\"kopyala\"><h2>scp ile kopyalama</h2><p>Kopyalama bitmeden analiz başlamasın diye dosyayı <code>.part</code> uzantısıyla gönderip bitince adını değiştirin:</p>")
                .append("<pre>scp dump.hprof sunucu:").append(esc(in)).append("/dump.hprof.part</pre><pre>ssh sunucu mv ").append(esc(in)).append("/dump.hprof.part ").append(esc(in)).append("/dump.hprof</pre>")
                .append("<p class=\"muted\">Dosya sıkıştırılmışsa önce açın: <code>gunzip dump.hprof.gz</code></p></section>");
        b.append("<section class=\"card\" id=\"otomatik\"><h2>OOM'da otomatik dump</h2><p>İzlenen uygulamanın JVM parametrelerine:</p>")
                .append("<pre>-XX:+HeapDumpOnOutOfMemoryError\n-XX:HeapDumpPath=").append(esc(in)).append("</pre>")
                .append("<p class=\"muted\">Dump doğrudan gelen kutusuna yazılır ve burada listelenir. Yazma sürerken dosyanın yanında “kopyalanıyor olabilir” görünür.</p></section>");
        b.append("<section class=\"card\" id=\"ayarlar\"><h2>Ayarlar</h2><p class=\"muted\">Değiştirmek için instance'ın <code>bin/setenv.sh</code> dosyası düzenlenip Tomcat yeniden başlatılır.</p><table><tbody>")
                .append(setting("HEAP_ANALYZER_INBOX", in, "Gelen kutusu ve tarayıcıdan yüklenen dosyalar; verilmezse JVM'in çalıştığı klasörde dumps" + (free >= 0 ? " · boş alan " + bytes(free) : "")))
                .append(setting("HEAP_ANALYZER_ROOTS", joinRoots(), "Sunucuda bul menüsünün açabildiği klasörler; verilmezse gelen kutusu. root'a ait klasörler açılmaz"))
                .append(setting("HEAP_ANALYZER_DUMP_DAYS", String.valueOf(Jobs.dumpDays()), "Gelen kutusundaki dump ve yarım yüklemelerin silinmeden önce kaldığı gün; 0 silmez. Diğer klasörlerdeki dosyalara dokunulmaz"))
                .append(setting("HEAP_ANALYZER_RESULT_DAYS", String.valueOf(Jobs.resultDays()), "Analiz sonuçlarının saklandığı gün; 0 silmez"))
                .append(setting("HEAP_ANALYZER_DATA", Jobs.data().toString(), "Analiz sonuçları"))
                .append(setting("HEAP_ANALYZER_XMX", Jobs.xmx(), "Analiz JVM'inin heap'i"))
                .append(setting("HEAP_ANALYZER_THREADS", String.valueOf(Jobs.readers()), "Paralel okuyucu thread sayısı"))
                .append("</tbody></table></section>");
        b.append("<section class=\"card\" id=\"sinirlar\"><h2>Sınırlar</h2><ul>")
                .append("<li>JDK 17+ HotSpot, sıkıştırılmamış <code>.hprof</code>.</li>")
                .append("<li>Tutulan bellek tahminidir (4 seviye örnekleme); tam retained size değildir.</li>")
                .append("<li>Bir nesneye birden çok yerden erişiliyorsa ilk bulunan sahip gösterilir.</li>")
                .append("<li>“Neden?” bölümü yalnızca bellekte hâlâ duran nesnelerden çıkar: çalışıp bitmiş ve silinmiş sorgu/servis çağrıları sayılamaz. Verinin hangi sorgudan geldiği tablo adı ile sınıf adı benzerliğinden tahmin edilir.</li>")
                .append("<li>Kimlik doğrulama yok; uygulamaya yalnızca güvenilen ağdan erişilmeli.</li></ul></section>");
        return page(req, "/help", "Yardım", b.toString(), 0);
    }

    private static String setting(String k, String v, String what) {
        return "<tr><td><code>" + esc(k) + "</code></td><td><code>" + esc(v) + "</code></td><td class=\"muted hide-sm\">" + esc(what) + "</td></tr>";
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
        return page(req, "/analyses", file, b.toString(), live ? 3 : 0);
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
                .append("<a href=\"#histogram\">Histogram</a>").append(partial ? "" : "<a href=\"#notlar\">Notlar</a>").append("</nav>");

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
                        .append("<progress max=\"1000\" value=\"").append(Math.round(share * 1000)).append("\"></progress>");
                Map<String, Object> cause = map(h.get("cause"));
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
                if (!its.isEmpty()) {
                    boolean open = rawList(cause.get("findings")).isEmpty();
                    b.append("<details").append(open ? " open" : "").append("><summary>Nesneden köke zincirler (").append(its.size()).append(")</summary>");
                    for (Map<String, Object> it : its) b.append(item(it, str(h.get("name"))));
                    b.append("</details>");
                }
                List<Object> frames = th.isEmpty() ? List.of() : rawList(th.get("frames"));
                if (!frames.isEmpty()) {
                    b.append("<details><summary>Thread stack (").append(frames.size()).append(" satır)</summary><pre class=\"stack\">");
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
        List<Object> find = rawList(c.get("findings"));
        List<Map<String, Object>> data = list(c.get("data"));
        List<Map<String, Object>> src = list(c.get("sources"));
        if (find.isEmpty() && data.isEmpty() && src.isEmpty()) return "";
        StringBuilder b = new StringBuilder("<div class=\"why\">");
        if (!find.isEmpty()) {
            b.append("<h3>Neden?</h3><ul class=\"findings\">");
            for (Object f : find) b.append("<li>").append(esc(str(f)).replaceAll("`([^`]+)`", "<code>$1</code>")).append("</li>");
            b.append("</ul>");
        }
        if (!data.isEmpty()) {
            b.append("<h3>Bellekteki veri</h3><div class=\"scroll\"><table class=\"compact\"><thead><tr><th>Nerede</th><th>Yapı</th><th>Eleman</th><th class=\"num\">Adet</th><th class=\"num\">Boyut</th><th class=\"num\">Eleman başı</th></tr></thead><tbody>");
            for (Map<String, Object> d : data) {
                String shape = Causes.simple(str(d.get("collection")));
                if (d.get("lists") != null) shape = Causes.simple(str(d.get("lists_class"))) + " içinde " + count(num(d.get("lists"))) + " × " + shape;
                b.append("<tr><td>").append(esc(str(d.get("where")))).append("</td><td><code>").append(esc(shape)).append("</code></td><td><code>")
                        .append(esc(d.get("element") == null ? "?" : Causes.simple(str(d.get("element"))))).append("</code></td><td class=\"num\">")
                        .append(d.get("count") == null ? "?" : count(num(d.get("count")))).append("</td><td class=\"num\">~").append(bytes(num(d.get("bytes"))))
                        .append("</td><td class=\"num\">").append(d.get("per_element") == null ? "" : "~" + bytes(num(d.get("per_element")))).append("</td></tr>");
            }
            b.append("</tbody></table></div>");
        }
        if (!src.isEmpty()) {
            b.append("<h3>Veri kaynakları</h3><div class=\"scroll\"><table class=\"compact\"><thead><tr><th>Tür</th><th>Sorgu / adres</th><th class=\"num\" title=\"Bu sorgu ya da çağrıya ait, bellekte hâlâ duran statement, result set, yanıt ya da metin sayısı\">Bellekte</th>")
                    .append("<th class=\"num\">fetchSize</th><th class=\"num\" title=\"Bu kaynaktan geldiği düşünülen veri: satır sayısı ve boyutu\">Veri</th><th class=\"num\" title=\"Satır sayısı / fetchSize: veritabanına yaklaşık gidiş sayısı\">DB'ye gidiş</th></tr></thead><tbody>");
            for (Map<String, Object> d : src) {
                String kind = str(d.get("kind"));
                b.append("<tr><td><span class=\"tag\">").append(esc(kind)).append("</span></td><td>");
                if (kind.equals("SQL")) b.append("<pre class=\"sql\">").append(esc(str(d.get("text")))).append("</pre>");
                else b.append("<code class=\"addr\">").append(esc(str(d.get("text")))).append("</code>");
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
            b.append("</tbody></table></div>");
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
