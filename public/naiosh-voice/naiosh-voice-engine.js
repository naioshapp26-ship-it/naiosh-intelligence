/*!
 * نظام نايوش الصوتي - وحدة الصوت الموحّدة v1.0
 *
 * تعمل خلف أي دليل صوتي يستخدم speechSynthesis في المتصفح دون تغيير واجهته:
 * إذا وُجد تسجيل بصوت نايوش للنص المطلوب يُشغَّل التسجيل، وإلا يبقى نطق المتصفح كما كان.
 *
 * التسجيلات: ملفات صوتية بجانب هذا الملف، وفهرسها recordings.json بالشكل:
 *   { "items": { "<مفتاح النص>": "clip.mp3" } }
 * مفتاح النص = NaioshVoice.key(text). يمكن تسجيل الدليل كاملاً في ملف واحد، أو كل جملة في ملف.
 */
(function (global) {
  "use strict";
  if (global.NaioshVoice) return;

  var script = document.currentScript;
  var base = (script && (script.getAttribute("data-base") || (script.src && script.src.replace(/[^\/]*$/, "")))) || "/naiosh-voice/";
  if (base.slice(-1) !== "/") base += "/";

  var items = {};
  var job = null; // التسجيل الجاري: { u, files, i, rate, pitch, volume, paused, started, loaded }
  var queue = []; // ما طُلب نطقه أثناء تشغيل تسجيل
  var audio = null;
  var pitched = {}; // url|pitch -> Promise<blob URL>

  function normalize(text) {
    return String(text == null ? "" : text)
      .normalize("NFC")
      .replace(/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, "")
      .replace(/\s+/g, " ")
      .trim();
  }

  // cyrb53: مفتاح ثابت قصير، نفسه في المتصفح وفي أداة تجهيز النصوص
  function key(text) {
    var s = normalize(text), a = 0xdeadbeef, b = 0x41c6ce57;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      a = Math.imul(a ^ c, 2654435761);
      b = Math.imul(b ^ c, 1597334677);
    }
    a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909);
    b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909);
    return (4294967296 * (2097151 & b) + (a >>> 0)).toString(36);
  }

  function sentences(text) {
    return normalize(text).split(/(?<=[.!?؟۔])\s+/).filter(Boolean);
  }

  function find(text) {
    if (!normalize(text)) return null;
    var whole = items[key(text)];
    if (whole) return [whole];
    var files = sentences(text).map(function (s) { return items[key(s)]; });
    return files.length && files.every(Boolean) ? files : null;
  }

  var ready = fetch(base + "recordings.json", { cache: "no-cache" })
    .then(function (r) { return r.ok ? r.json() : { items: {} }; })
    .then(function (j) { items = (j && j.items) || {}; })
    .catch(function () { items = {}; });

  function fire(u, type, error) {
    var e = new Event(type);
    if (error) e.error = error;
    u.dispatchEvent(e);
  }

  function clamp(v, lo, hi, d) { v = Number(v); return isFinite(v) ? Math.max(lo, Math.min(hi, v)) : d; }

  // تغيير حدة النبرة مستقلة عن السرعة: إعادة عيّنة بمعامل p ثم تشغيل بسرعة rate/p مع حفظ النبرة
  function wav(buf) {
    var ch = buf.getChannelData(0), n = ch.length, v = new DataView(new ArrayBuffer(44 + n * 2)), i;
    function str(o, s) { for (var k = 0; k < s.length; k++) v.setUint8(o + k, s.charCodeAt(k)); }
    str(0, "RIFF"); v.setUint32(4, 36 + n * 2, true); str(8, "WAVEfmt "); v.setUint32(16, 16, true);
    v.setUint16(20, 1, true); v.setUint16(22, 1, true); v.setUint32(24, buf.sampleRate, true);
    v.setUint32(28, buf.sampleRate * 2, true); v.setUint16(32, 2, true); v.setUint16(34, 16, true);
    str(36, "data"); v.setUint32(40, n * 2, true);
    for (i = 0; i < n; i++) v.setInt16(44 + i * 2, Math.max(-1, Math.min(1, ch[i])) * 0x7fff, true);
    return new Blob([v.buffer], { type: "audio/wav" });
  }
  function source(url, p) {
    if (Math.abs(p - 1) < 0.02) return null;
    var k = url + "|" + p.toFixed(2);
    if (!pitched[k]) {
      pitched[k] = fetch(url).then(function (r) { return r.arrayBuffer(); }).then(function (ab) {
        var Off = global.OfflineAudioContext || global.webkitOfflineAudioContext;
        return new Off(1, 1, 32000).decodeAudioData(ab).then(function (b) {
          var ctx = new Off(1, Math.ceil(b.duration / p * 32000), 32000), s = ctx.createBufferSource();
          s.buffer = b; s.playbackRate.value = p; s.connect(ctx.destination); s.start();
          return ctx.startRendering();
        });
      }).then(function (b) { return URL.createObjectURL(wav(b)); });
      pitched[k].catch(function () { delete pitched[k]; });
    }
    return pitched[k];
  }

  function finish(j, error) {
    if (job !== j) return;
    job = null;
    if (audio) audio.pause();
    fire(j.u, error ? "error" : "end", error);
    if (!job && queue.length) speak(queue.shift());
  }

  function playFile(j) {
    if (job !== j) return;
    if (j.i >= j.files.length) return finish(j);
    if (!audio) audio = new Audio();
    j.loaded = false;
    var url = new URL(j.files[j.i], new URL(base, location.href)).href;
    function start(src, p) {
      if (job !== j) return;
      audio.src = src;
      audio.defaultPlaybackRate = audio.playbackRate = clamp(j.rate / p, 0.25, 4, 1);
      audio.preservesPitch = audio.webkitPreservesPitch = true;
      audio.volume = j.volume;
      audio.onended = function () { j.i++; playFile(j); };
      audio.onerror = function () { finish(j, "audio-hardware"); };
      j.loaded = true;
      if (!j.paused) run(j);
    }
    var made = source(url, j.pitch);
    if (made) made.then(function (src) { start(src, j.pitch); }, function () { start(url, 1); });
    else start(url, 1);
  }

  function run(j) {
    var p = audio.play();
    function on() { if (job === j && !j.started) { j.started = true; fire(j.u, "start"); } }
    if (p && p.then) p.then(on, function (e) {
      // AbortError: استُبدل المصدر أو أوقف المستخدم التشغيل
      if (e && e.name === "AbortError") return;
      finish(j, e && e.name === "NotAllowedError" ? "not-allowed" : "audio-hardware");
    });
    else on();
  }

  var synth = global.speechSynthesis;
  var speak = null;
  if (synth) {
    var proto = Object.getPrototypeOf(synth);
    var native = {
      speak: synth.speak.bind(synth), cancel: synth.cancel.bind(synth),
      pause: synth.pause.bind(synth), resume: synth.resume.bind(synth)
    };
    var getter = function (name) {
      var d = Object.getOwnPropertyDescriptor(proto, name);
      return function () { return d && d.get ? d.get.call(synth) : false; };
    };
    var isSpeaking = getter("speaking"), isPaused = getter("paused"), isPending = getter("pending");
    var waiting = null; // طلب وصل قبل تحميل الفهرس

    speak = function (u) {
      if (job) { queue.push(u); return; }
      var files = find(u.text);
      if (!files) return native.speak(u);
      native.cancel();
      job = {
        u: u, files: files, i: 0, paused: false, started: false, loaded: false,
        rate: clamp(u.rate, 0.5, 2, 1), volume: clamp(u.volume, 0, 1, 1),
        pitch: clamp(u.naioshPitch != null ? u.naioshPitch : u.pitch, 0.5, 2, 1)
      };
      playFile(job);
    };

    var loaded = false;
    ready.then(function () { loaded = true; });
    var over = {
      speak: function (u) {
        if (loaded) return speak(u);
        var w = waiting = { list: (waiting ? waiting.list : []).concat(u) };
        ready.then(function () { if (waiting === w) { waiting = null; w.list.forEach(speak); } });
      },
      cancel: function () {
        waiting = null;
        queue = [];
        if (job) { job = null; audio && audio.pause(); }
        native.cancel();
      },
      pause: function () {
        if (!job) return native.pause();
        job.paused = true; if (audio) audio.pause(); fire(job.u, "pause");
      },
      resume: function () {
        if (!job) return native.resume();
        if (!job.paused) return;
        job.paused = false; if (job.loaded) run(job); fire(job.u, "resume");
      }
    };
    Object.keys(over).forEach(function (n) {
      Object.defineProperty(synth, n, { configurable: true, writable: true, value: over[n] });
    });
    Object.defineProperty(synth, "speaking", { configurable: true, get: function () { return !!job || !!waiting || isSpeaking(); } });
    Object.defineProperty(synth, "paused", { configurable: true, get: function () { return job ? job.paused : isPaused(); } });
    Object.defineProperty(synth, "pending", { configurable: true, get: function () { return !!waiting || isPending(); } });
  }
  global.addEventListener("pagehide", function () { if (synth) synth.cancel(); });

  global.NaioshVoice = {
    base: base, ready: ready, key: key, sentences: sentences, normalize: normalize,
    /** هل يوجد تسجيل بصوت نايوش لهذا النص كاملاً؟ */
    has: function (text) { return !!find(text); }
  };
})(window);
