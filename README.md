# Heap Analyzer

Büyük bir hprof dosyasında belleği hangi thread'in, işin veya SQL'in tuttuğunu indeks kurmadan, birkaç dakikada bulan WAR.

## Nasıl çalışır
- Tomcat yalnızca sayfaları sunar; her analiz kendi JVM'inde çalışır (`-Xmx` = `HEAP_ANALYZER_XMX`) ve bitince belleği sisteme geri verir.
- Analizler sırayla, tek tek çalışır.
- **1. geçiş:** sınıf histogramı, en büyük nesneler, GC kökleri, thread stack'leri.
- **Sonraki geçişler:**
  - Büyük nesnelerden GC köküne kadar sahip zinciri (thread yerel değişkeni, statik alan…).
  - Örneklemeyle tutulan bellek tahmini.
  - Thread'in yakınındaki Spring Batch step/job adları ve SQL.
- **Neden?** (her sahip için):
  - Belleğin durduğu koleksiyon, eleman sayısı, eleman sınıfı, eleman başı boyut; iç içe listelerde liste sayısı (aynı sorgu/çağrı N kez).
  - Thread'in yakınındaki JDBC statement/result set, Hibernate oturumu, HTTP yanıtı, Jackson JSON ağacı: bellekte kaç kez durduğu, fetchSize, satır sayısı, yanıt boyutu.
  - Verinin geldiği sorgu (tablo adı ↔ eleman sınıfı), fetchSize'a göre veritabanına gidiş sayısı.
  - Spring Batch sayaçları (okunan/yazılan/commit).
  - Bunları bağlayan kısa bulgular. Bellekten silinmiş sorgu/çağrılar görünmez.
- Her geçiş dosyayı baştan sona okur; heap segmentleri `HEAP_ANALYZER_THREADS` thread ile paralel işlenir.

## Ölçümler (bu makinede)
| Dump | Nesne | Süre | Geçiş | Analiz JVM RSS |
|---|---|---|---|---|
| 0,5 GB | 10 M | 3 sn | 7 | ~320 MB |
| 3,5 GB | 70 M | 11–15 sn | 7 | ~290 MB |
| 19,1 GB (sentetik, `HprofWriter`) | 270 M | 104–108 sn | 6 | ~1,4 GB |

- 20 GB testinde her geçiş ~15 sn (~1,3 GB/sn, NVMe); 40 GB için ~4 dakika beklenir.
- 1,4 GB'ın çoğu bağlı liste (18 M düğüm) atlama tablosu; bağlı yapı yoksa ~300 MB.

## Test dump'ı üretme
- Gerçek JVM: `fixture.HeapFixture` (heap kadar RAM gerekir).
- Sentetik, istenen boyutta, RAM gerektirmez: `fixture.HprofWriter` (2 batch thread, statik cache, LinkedList; bilinen paylarla).
```bash
java -cp heap/target/test fixture.HprofWriter /data/tmp/test.hprof 20
```

## Derleme
- Hazır WAR: `release/heap-analyzer.war` (Tomcat 10.1+, JDK 17+).
```bash
heap/build.sh
```

## Kurulum (tc Server)
- **Instance:** `heap-analyzer`, port 8093: `/data/tomcats/tc-server-10.1.61/instances/heap-analyzer`
- **Ayarlar** (`bin/setenv.sh`):
  - `HEAP_ANALYZER_INBOX`: `.hprof` dosyalarının konduğu klasör. Bu instance'ta Tomcat kurulumunun iki üst klasöründe `dumps`: `"$(cd "$CATALINA_HOME/../.." && pwd)/dumps"`. Verilmezse JVM'in çalıştığı klasörde `dumps` açılır (`rwxr-x---`).
  - `HEAP_ANALYZER_ROOTS`: "Sunucudan Al" sekmesinin açabildiği klasörler, `:` ile ayrılır (varsayılan gelen kutusu). root'a ait klasörler ve altları açılmaz.
  - `HEAP_ANALYZER_DUMP_DAYS`: gelen kutusundaki dump ve yarım yüklemelerin silinmeden önce kaldığı gün (varsayılan 7, 0 silmez).
  - `HEAP_ANALYZER_RESULT_DAYS`: analiz sonuçlarının saklandığı gün (varsayılan 30, 0 silmez).
  - `HEAP_ANALYZER_DATA`: analiz sonuçları (varsayılan `$CATALINA_BASE/data/heap-analyzer`).
  - `HEAP_ANALYZER_XMX`: analiz JVM'inin heap'i (varsayılan `2g`).
  - `HEAP_ANALYZER_THREADS`: paralel okuyucu sayısı (varsayılan en fazla 8).

## Arayüz
- **Menü:** Dump'lar, Analizler, Uygulama Ayarları.
- **Dump'lar:** gelen kutusundaki dump'lar (alt klasörler dahil, `test-dumps/abc.hprof` gibi) ve "Dump ekle" sekmeleri.
- **Analiz:**
  - Her sahip kartında tek satır veri akışı (tablo · işlem · kayıt · bellek · DB gidişi).
  - Açılıp kapanan bölümler: Ne oluyor?, Veri akışı, Bellekteki veri, Veri kaynakları, Bellek nasıl bağlı? (thread → çağrı → yapı ağacı), Teknik ayrıntı, Thread stack.
  - Hibernate eşleme SQL'i yalnızca tablo/komut bulmak için kullanılır; çalışan sorgu sayılmaz.

## Dump koyma
- **1 Sunucudan Al:** `HEAP_ANALYZER_ROOTS` altındaki bir .hprof'u yerinde analiz eder.
- **2 Başka Sunucudan Al:**
  - Sunucu, port, kullanıcı, şifre ve uzak yol ile `ssh`/`scp` (sistem OpenSSH) üzerinden gelen kutusuna çeker.
  - Şifre saklanmaz; `SSH_ASKPASS` ile yalnızca aktarım sırasında kullanılır. Host anahtarı ilk bağlantıda `known_hosts`'a (veri klasöründe) eklenir.
  - Kaydedilecek adda `/` varsa gelen kutusunun altında klasör açılır (en çok 4 seviye, `rwxr-x---`); `..` ve gizli klasörler temizlenir.
  - Dosya önce gizli `.part` olarak iner, hprof başlığı kontrol edilir, sonra yerine taşınır. İsteğe bağlı olarak analiz otomatik başlar.
- **3 Lokalden Yükle:** tarayıcıdan 32 MB'lık parçalarla, kaldığı yerden devam ederek (`<ad>.<boyut>.upload` → `<ad>.hprof`).
- Elle scp:
```bash
scp dump.hprof sunucu:/data/tomcats/tc-server-10.1.61/dumps/dump.hprof.part
```
```bash
ssh sunucu mv /data/tomcats/tc-server-10.1.61/dumps/dump.hprof.part /data/tomcats/tc-server-10.1.61/dumps/dump.hprof
```

## Komut satırı
```bash
java -Xmx2g -cp heap/target/classes io.heapanalyzer.Main dump.hprof cikti/ --mask
```

## Sınırlar
- JDK 17+ HotSpot, sıkıştırılmamış `.hprof`.
- Tutulan bellek tahminidir (4 seviye örnekleme); tam retained size değildir.
- Bir nesneye birden çok yerden erişiliyorsa ilk bulunan sahip gösterilir.
- Temizlik günde bir çalışır: gelen kutusundaki dump'lar geldikleri günden 7 gün sonra, analizler 30 gün sonra silinir. Alt klasörlerdeki dump'lar da silinir, boşalan klasör kaldırılır. Okunmakta olan dump ertesi güne kalır; gelen kutusu dışındaki dosyalara dokunulmaz.
- Kimlik doğrulama yok; instance'a yalnızca güvenilen ağdan erişilmeli.
