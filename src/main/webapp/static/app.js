// Confirmations for destructive forms, the reload of pages with work running, and the chunked, resumable upload.
(function () {
  'use strict';
  var ctx = document.body.getAttribute('data-ctx') || '';

  document.addEventListener('submit', function (e) {
    var m = e.target.getAttribute('data-confirm');
    if (m && !window.confirm(m)) { e.preventDefault(); return; }
    // the list's single "SQL değerlerini gizle" switch decides for whichever Analiz et button was pressed
    var mask = e.target.querySelector('input.mask'), all = document.getElementById('maskAll');
    if (mask && all) mask.disabled = !all.checked;
  });

  // pages with work running reload themselves, but never under a running upload or a form that has been typed into
  var every = parseInt(document.body.getAttribute('data-refresh') || '0', 10), typed = false;
  document.addEventListener('input', function () { typed = true; });
  if (every > 0) setInterval(function () { if (!typed && !window.uploading) location.reload(); }, every * 1000);

  // a holder card's sections open or close together
  document.addEventListener('click', function (e) {
    var t = e.target.closest ? e.target.closest('[data-sec]') : null;
    if (!t) return;
    var card = t.closest('.card');
    if (!card) return;
    var open = t.getAttribute('data-sec') === 'open';
    card.querySelectorAll('details.sec').forEach(function (d) { d.open = open; });
  });

  var box = document.getElementById('upload');
  if (!box) return;

  var $ = function (id) { return document.getElementById(id); };
  var input = $('file'), drop = $('drop'), go = $('go'), prog = $('prog'), bar = $('bar'),
      ptext = $('ptext'), pspeed = $('pspeed'), pause = $('pause'), cancel = $('cancel'), msg = $('msg');
  var file = null, xhr = null, running = false, paused = false, cancelled = false, name = null;

  function bytes(n) {
    var u = [[1073741824, 'GB'], [1048576, 'MB'], [1024, 'KB']];
    for (var i = 0; i < u.length; i++) if (n >= u[i][0]) return (n / u[i][0]).toFixed(1) + ' ' + u[i][1];
    return n + ' B';
  }
  function duration(s) {
    s = Math.max(0, Math.round(s));
    if (s < 60) return s + ' sn';
    if (s < 3600) return Math.floor(s / 60) + ' dk ' + (s % 60) + ' sn';
    return Math.floor(s / 3600) + ' sa ' + Math.floor((s % 3600) / 60) + ' dk';
  }
  function say(text, kind) {
    msg.className = kind ? 'note ' + kind : '';
    msg.textContent = text || '';
  }
  function q(o) {
    return Object.keys(o).map(function (k) { return encodeURIComponent(k) + '=' + encodeURIComponent(o[k]); }).join('&');
  }
  function request(method, url, body, onProgress) {
    return new Promise(function (resolve, reject) {
      xhr = new XMLHttpRequest();
      xhr.open(method, url);
      if (body instanceof Blob) xhr.setRequestHeader('Content-Type', 'application/octet-stream');
      if (onProgress) xhr.upload.onprogress = function (e) { onProgress(e.loaded); };
      xhr.onload = function () {
        var j = {};
        try { j = JSON.parse(xhr.responseText); } catch (err) { /* not json */ }
        resolve({ status: xhr.status, body: j });
      };
      xhr.onerror = function () { reject(new Error('net')); };
      xhr.onabort = function () { reject(new Error('abort')); };
      xhr.send(body || null);
    });
  }
  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }

  function pick(f) {
    if (running) return;
    file = f || null;
    if (!file) return;
    $('dropTitle').textContent = file.name;
    $('dropSub').textContent = bytes(file.size) + ' · başka bir dosya için yeniden tıklayın';
    drop.classList.add('picked');
    go.disabled = false;
    prog.hidden = true;
    say(/\.hprof$/i.test(file.name) ? '' : 'Dosya adı .hprof ile bitmiyor; içeriği yine de kontrol edilecek.', 'warn');
  }

  input.addEventListener('change', function () { pick(input.files[0]); });
  ['dragenter', 'dragover'].forEach(function (t) {
    drop.addEventListener(t, function (e) { e.preventDefault(); drop.classList.add('over'); });
  });
  ['dragleave', 'drop'].forEach(function (t) {
    drop.addEventListener(t, function (e) { e.preventDefault(); drop.classList.remove('over'); });
  });
  drop.addEventListener('drop', function (e) { if (e.dataTransfer.files.length) pick(e.dataTransfer.files[0]); });

  window.addEventListener('beforeunload', function (e) {
    if (running) { e.preventDefault(); e.returnValue = ''; }
  });

  go.addEventListener('click', function () { if (file && !running) start(); });
  pause.addEventListener('click', function () {
    if (running) { paused = true; if (xhr) xhr.abort(); }
    else if (file) start();
  });
  cancel.addEventListener('click', function () {
    if (!window.confirm('Yükleme iptal edilsin ve gelen parçalar silinsin mi?')) return;
    cancelled = true;
    if (xhr) xhr.abort();
    if (!running) discard();
  });

  function discard() {
    if (name) request('POST', ctx + '/upload/cancel?' + q({ name: name, size: file.size }));
    running = false;
    prog.hidden = true;
    go.disabled = false;
    input.disabled = false;
    say('Yükleme iptal edildi.', '');
  }

  function show(done, startDone, t0) {
    bar.value = Math.floor(1000 * done / file.size);
    ptext.textContent = bytes(done) + ' / ' + bytes(file.size) + ' · %' + (100 * done / file.size).toFixed(1);
    var secs = (Date.now() - t0) / 1000, rate = (done - startDone) / Math.max(secs, 0.001);
    if (secs > 2 && rate > 0) pspeed.textContent = bytes(rate) + '/sn · kalan ~' + duration((file.size - done) / rate);
  }

  async function start() {
    window.uploading = true;
    running = true; paused = false; cancelled = false;
    go.disabled = true; input.disabled = true;
    prog.hidden = false; pause.textContent = 'Duraklat';
    say('Başlıyor…', '');
    var offset, t0 = Date.now(), startDone, retries = 0;
    try {
      var s = await request('GET', ctx + '/upload/status?' + q({ name: file.name, size: file.size }));
      if (s.status !== 200) throw new Error(s.body.error || ('Sunucu hatası ' + s.status));
      name = s.body.name; offset = s.body.offset; startDone = offset;
      var chunk = s.body.chunk || 33554432;
      say(offset > 0 ? 'Yarım kalan yükleme bulundu; %' + (100 * offset / file.size).toFixed(1) + "'ten devam ediliyor." : name + ' olarak gelen kutusuna yükleniyor.', '');
      show(offset, startDone, t0);
      while (offset < file.size) {
        var end = Math.min(file.size, offset + chunk), base = offset;
        var r;
        try {
          r = await request('POST', ctx + '/upload/chunk?' + q({ name: name, size: file.size, offset: base }), file.slice(base, end),
            function (n) { show(base + n, startDone, t0); });
        } catch (err) {
          if (err.message === 'abort') throw err;
          if (++retries > 8) throw new Error('Bağlantı tekrar tekrar koptu. Aynı dosyayı seçip yeniden başlatın; kaldığı yerden devam eder.');
          say('Bağlantı koptu, yeniden deneniyor (' + retries + '/8)…', 'warn');
          await sleep(1000 * Math.min(30, Math.pow(2, retries)));
          var st = await request('GET', ctx + '/upload/status?' + q({ name: file.name, size: file.size }));
          if (st.status !== 200) throw new Error(st.body.error || ('Sunucu hatası ' + st.status));
          offset = st.body.offset;
          continue;
        }
        if (r.status === 409 && typeof r.body.offset === 'number') { offset = r.body.offset; continue; }
        if (r.status !== 200) throw new Error(r.body.error || ('Sunucu hatası ' + r.status));
        if (retries) say(name + ' olarak gelen kutusuna yükleniyor.', '');
        retries = 0;
        offset = r.body.offset;
        show(offset, startDone, t0);
      }
      say('Dosya tamamlandı, kontrol ediliyor…', '');
      var opts = { name: name, size: file.size };
      if ($('auto').checked) opts.start = 1;
      if ($('mask').checked) opts.mask = 1;
      var d = await request('POST', ctx + '/upload/done?' + q(opts));
      if (d.status !== 200) throw new Error(d.body.error || ('Sunucu hatası ' + d.status));
      running = false; window.uploading = false;
      say(d.body.file + ' gelen kutusunda. ' + (d.body.analysis ? 'Analiz sayfasına geçiliyor…' : 'Dump\'lar sayfasına geçiliyor…'), 'ok');
      setTimeout(function () { location.href = ctx + (d.body.analysis ? '/a/' + encodeURIComponent(d.body.analysis) : '/'); }, 800);
    } catch (err) {
      running = false; window.uploading = false;
      if (cancelled) { discard(); return; }
      if (paused || err.message === 'abort') {
        pause.textContent = 'Devam et';
        say('Duraklatıldı. Devam etmek için “Devam et”e basın.', '');
        return;
      }
      go.disabled = false; input.disabled = false;
      say(err.message, 'bad');
    }
  }
})();
