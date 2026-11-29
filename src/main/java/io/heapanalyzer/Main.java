package io.heapanalyzer;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The analysis as its own program, so it runs in a JVM of its own with its own heap, apart from Tomcat:
 * java -Xmx2g -cp WEB-INF/classes io.heapanalyzer.Main dump.hprof outDir [--mask] [--threads N] [--passes N]
 * It writes progress.json while it runs, result.json (first partial, then complete) and error.txt when it fails.
 */
public final class Main {
    private Main() {}

    public static void main(String[] args) throws Exception {
        if (args.length < 2) { System.err.println("usage: Main dump.hprof outDir [--mask] [--threads N] [--passes N]"); System.exit(2); }
        Path hprof = Path.of(args[0]), out = Path.of(args[1]);
        boolean mask = false;
        int threads = Math.min(8, Runtime.getRuntime().availableProcessors()), passes = 10;
        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--mask" -> mask = true;
                case "--threads" -> threads = Integer.parseInt(args[++i]);
                case "--passes" -> passes = Integer.parseInt(args[++i]);
                default -> { System.err.println("unknown option " + args[i]); System.exit(2); }
            }
        }
        Files.createDirectories(out);
        long t0 = System.currentTimeMillis();
        String[] phase = {"Başlıyor"};
        int[] pass = {0};
        long[] prog = {0, 1};
        Thread writer = new Thread(() -> {
            while (!Thread.currentThread().isInterrupted()) {
                progress(out, "running", phase[0], pass[0], prog[0], prog[1], t0, null);
                try { Thread.sleep(1000); } catch (InterruptedException e) { return; }
            }
        }, "progress");
        writer.setDaemon(true);
        writer.start();
        try (Engine e = new Engine(hprof, threads, (ph, p, done, total) -> { phase[0] = ph; pass[0] = p; prog[0] = done; prog[1] = total; })) {
            Analysis a = new Analysis(e, mask, passes, r -> write(out.resolve("result.json"), Json.write(r)));
            Map<String, Object> r = a.run();
            write(out.resolve("result.json"), Json.write(r));
            writer.interrupt();
            progress(out, "done", "Bitti", e.passes, 1, 1, t0, null);
            System.out.printf("done in %.1f s, %d passes%n", (System.currentTimeMillis() - t0) / 1000.0, e.passes);
        } catch (Throwable ex) {
            writer.interrupt();
            StringWriter sw = new StringWriter();
            ex.printStackTrace(new PrintWriter(sw));
            write(out.resolve("error.txt"), sw.toString());
            progress(out, "failed", phase[0], pass[0], prog[0], prog[1], t0, ex.getMessage() == null ? ex.toString() : ex.getMessage());
            System.err.println(sw);
            System.exit(1);
        }
    }

    static synchronized void progress(Path out, String state, String phase, int pass, long done, long total, long t0, String error) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("state", state);
        m.put("phase", phase);
        m.put("pass", pass);
        m.put("percent", total > 0 ? Math.min(100.0, 100.0 * done / total) : 0.0);
        m.put("elapsed_s", (System.currentTimeMillis() - t0) / 1000.0);
        m.put("pid", ProcessHandle.current().pid());
        if (error != null) m.put("error", error);
        write(out.resolve("progress.json"), Json.write(m));
    }

    /** Writes through a temporary file and a rename, so a reader never sees half a file. */
    static void write(Path p, String text) {
        try {
            Path tmp = p.resolveSibling(p.getFileName() + ".tmp");
            Files.writeString(tmp, text, StandardCharsets.UTF_8);
            Files.move(tmp, p, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}
