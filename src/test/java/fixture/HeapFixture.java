package fixture;

import com.sun.management.HotSpotDiagnosticMXBean;
import org.springframework.batch.core.*;

import java.lang.management.ManagementFactory;
import java.math.BigDecimal;
import java.util.*;
import java.util.concurrent.CountDownLatch;

/**
 * Builds a heap that looks like a batch job running out of memory, then dumps it:
 * thread "batch-worker-3" holds a large list of invoices in a local variable, with a step, a job and a statement nearby;
 * a static cache holds a smaller map. Usage: HeapFixture out.hprof [invoices]
 */
public class HeapFixture {
    static final Map<String, byte[]> CACHE = new HashMap<>();

    static final class Invoice {
        final String no; final BigDecimal amount; final byte[] payload = new byte[64];
        Invoice(int i) { no = "INV-" + i; amount = BigDecimal.valueOf(i, 2); }
    }

    static final class Statement {
        final String sql;
        Statement(String sql) { this.sql = sql; }
    }

    static final class Reader {
        final Statement statement;
        Reader(Statement s) { statement = s; }
        List<Invoice> readAll(int n, CountDownLatch ready, CountDownLatch done) throws InterruptedException {
            List<Invoice> list = new ArrayList<>();
            for (int i = 0; i < n; i++) list.add(new Invoice(i));
            ready.countDown();
            done.await();
            return list;
        }
    }

    public static void main(String[] a) throws Exception {
        int n = a.length > 1 ? Integer.parseInt(a[1]) : 2_000_000;
        for (int i = 0; i < 20_000; i++) CACHE.put("k" + i, new byte[512]);
        CountDownLatch ready = new CountDownLatch(1), done = new CountDownLatch(1);
        Thread t = new Thread(() -> {
            StepExecution step = new StepExecution("readInvoices", new JobExecution(new JobInstance("invoiceExportJob")));
            Reader reader = new Reader(new Statement("SELECT ID, NO, AMOUNT FROM INVOICE_LINE WHERE CUSTOMER_ID = 4711 AND STATUS = 'OPEN'"));
            try {
                List<Invoice> l = reader.readAll(n, ready, done);
                System.out.println(l.size() + " " + step);
            } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        }, "batch-worker-3");
        t.start();
        ready.await();
        HotSpotDiagnosticMXBean mx = ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class);
        mx.dumpHeap(a[0], true);
        done.countDown();
        t.join();
    }
}
