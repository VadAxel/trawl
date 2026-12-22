(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  function kept(key) { try { return sessionStorage.getItem(key); } catch (e) { return null; } }
  function keep(key, value) { try { sessionStorage.setItem(key, value); return true; } catch (e) { return false; } }
  function addressState() {
    var v = {};
    location.hash.slice(1).split('&').forEach(function (part) {
      var at = part.indexOf('=');
      try { v[at < 0 ? 'token' : part.slice(0, at)] = decodeURIComponent(part.slice(at + 1)); } catch (e) { return; }
    });
    return v;
  }
  function address(state) { return location.pathname + location.search + (bare || state ? '#' + [bare, state].filter(Boolean).join('&') : ''); }
  var token = kept('trawl-token') || '', bare = '';
  function takeToken() {
    var given = addressState().token, had = token;
    if (!given) return false;
    token = given; bare = keep('trawl-token', token) ? '' : token;
    history.replaceState(history.state, '', address(location.hash.slice(1).split('&').filter(function (part) { return part.indexOf('=') > 0; }).join('&')));
    return token !== had;
  }
  takeToken();
  var S = { q: '', sort: 'bytes', desc: true, group: '', flow: -1, frame: -1, col: 0, summary: null, hexMode: false, view: 'packets', wideGo: false, days: false, convFlags: false };

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }
  var GENERAL = { status: 1, ls: 1, open: 1, close: 1, cancel: 1, room: 1, help: 1 };
  function inView() { return S.summary ? S.summary.cap : ''; }
  function replaced(asked) {
    if (asked !== inView() || S.stale) return;
    S.stale = true; poll();
  }
  function api(name, params, post) {
    var qs = [], asked = GENERAL[name] ? '' : inView();
    if (asked) params = Object.assign({ cap: asked }, params || {});
    for (var k in params || {}) if (params[k] !== undefined && params[k] !== null) qs.push(k + '=' + encodeURIComponent(params[k]));
    var opt = { headers: { 'X-Trawl': token } };
    if (post) { opt.method = 'POST'; opt.body = JSON.stringify(params || {}); opt.headers['Content-Type'] = 'application/json'; }
    return fetch('/api/' + name + (post || !qs.length ? '' : '?' + qs.join('&')), opt).then(function (r) {
      return r.json().then(function (j) {
        if (r.status === 202) { var e = new Error('searching'); e.pending = j.pending; throw e; }
        if (r.status === 409 && asked) { replaced(asked); return new Promise(function () {}); }
        if (!r.ok) throw new Error(j.error || r.status);
        return j;
      });
    });
  }
  function unit(n, units) {
    n = Number(n) || 0;
    for (var i = 0; i < units.length; i++) {
      if (Math.abs(n) < 999.5 || i === units.length - 1) return i === 0 ? Math.round(n) + units[0] : (n >= 99.95 ? n.toFixed(0) : n.toFixed(1)) + units[i];
      n /= 1000;
    }
  }
  function fBytes(n) { return unit(n, [' B', ' kB', ' MB', ' GB', ' TB']); }
  function fInt(n) { return String(Math.round(n)).replace(/\B(?=(\d{3})+$)/g, ','); }
  function fCount(n) { return n < 10000 ? fInt(n) : unit(n, ['', 'K', 'M', 'B']); }
  function many(n, word) { return fCount(n) + ' ' + word + (n === 1 ? '' : 's'); }
  function exactCount(n) { return n < 10000 ? '' : fInt(n); }
  function exactBytes(n) { return n < 1000 ? '' : fInt(n) + ' B'; }
  function eachWay(r) { return r.length > 42 ? 'up ' + fInt(r[41]) + '  down ' + fInt(r[42]) : exactCount(r[12]); }
  function borrowed(r) { return r[40] === 2; }
  function fromDns(r) { return borrowed(r) ? 'from DNS' : ''; }
  function fDur(s) {
    if (s < 0.0005) return '0';
    if (s < 1) return Math.round(s * 1000) + 'ms';
    if (s < 60) return s.toFixed(s < 10 ? 2 : 1) + 's';
    if (s < 3600) return Math.floor(s / 60) + 'm' + ('0' + Math.floor(s % 60)).slice(-2);
    if (s < 86400) return Math.floor(s / 3600) + 'h' + ('0' + Math.floor(s % 3600 / 60)).slice(-2);
    return Math.floor(s / 86400) + 'd' + Math.floor(s % 86400 / 3600) + 'h';
  }
  function p2(n) { return ('0' + n).slice(-2); }
  var DAY = 86400, NEAR = 60, DATED = 44;
  function fTime(ts, ms) {
    var d = new Date(ts * 1000);
    return p2(d.getHours()) + ':' + p2(d.getMinutes()) + ':' + p2(d.getSeconds()) + (ms ? '.' + ('00' + d.getMilliseconds()).slice(-3) : '');
  }
  function fDay(ts) { var d = new Date(ts * 1000); return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()); }
  function fClock(ts, ms) { return (S.days ? fDay(ts).slice(5) + ' ' : '') + fTime(ts, ms); }
  function fDate(ts) { return fDay(ts) + ' ' + fTime(ts); }
  function fUtc(ts) { return new Date(ts * 1000).toISOString().replace('T', ' ').replace('Z', ' UTC'); }
  function fZone(ts) {
    var east = -new Date(ts * 1000).getTimezoneOffset(), m = Math.abs(east);
    return 'UTC' + (east ? (east < 0 ? '-' : '+') + Math.floor(m / 60) + (m % 60 ? ':' + p2(m % 60) : '') : '');
  }
  function fExact(p) {
    var dot = p.time ? p.time.indexOf('.') : -1;
    return fDate(p.ts) + (dot < 0 ? '' : p.time.slice(dot));
  }
  function flag(cc) { return cc && cc.length === 2 ? String.fromCodePoint(0x1F1A5 + cc.charCodeAt(0), 0x1F1A5 + cc.charCodeAt(1)) + ' ' : ''; }
  function css(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }
  var TLSV = { 0x0300: 'ssl3', 0x0301: '1.0', 0x0302: '1.1', 0x0303: '1.2', 0x0304: '1.3' };
  function tlsText(v) { return TLSV[v] || (v ? '0x' + ('000' + v.toString(16)).slice(-4) : ''); }
  var FLAGS = [[8388608, 'lead'], [2, 'bad'], [4, 'badfp'], [128, 'scan'], [16, 'beacon'], [2097152, 'guess'], [4194304, 'fanout'], [16777216, 'drop'], [1, 'noise'],
    [8, 'rare'], [32, 'rarefp'], [64, 'thin'], [256, 'syn'], [2048, 'offport'], [4096, 'login'], [8192, 'damaged'], [16384, 'selfsigned'],
    [65536, 'dnstun'], [131072, 'icmptun'], [262144, 'upload'], [524288, 'frag'], [1048576, 'inbound'],
    [33554432, 'certname'], [67108864, 'expired'], [134217728, 'nxdomain'], [268435456, 'roast'], [536870912, 'long']];
  var CHIPS = [['lead', 'lead'], ['scan', 'scan'], ['bad', 'bad ip'], ['badfp', 'bad fp'], ['guess', 'guess'], ['fanout', 'fanout'], ['drop', 'drop'], ['beacon', 'beacon']];
  var MORE = ['rare', 'rarefp', 'thin', 'offport', 'login', 'selfsigned', 'damaged', 'tunnel', 'upload', 'dnstun', 'icmptun', 'frag', 'syn', 'internal', 'external', 'inbound', 'certname', 'expired', 'nxdomain', 'roast', 'long'];
  var HOT = { lead: 1, bad: 1, badfp: 1, scan: 1, beacon: 1 };
  var HELP = null, WHY = {}, KEY = {};
  function learn() {
    return api('help').then(function (h) {
      HELP = h;
      h.flags.forEach(function (f) { WHY[f[0]] = f[1]; });
      h.keys.forEach(function (k) { KEY[k[0]] = k[1].split(':')[0]; });
    }, function () { HELP = null; });
  }

  S.terms = [];
  var dragFrom = -1;
  function split(q) {
    var out = [], cur = '', depth = 0, quoted = false;
    for (var i = 0; i < q.length; i++) {
      var c = q[i];
      if (quoted) { cur += c; if (c === '\\' && i + 1 < q.length) cur += q[++i]; else if (c === '"') quoted = false; continue; }
      if (c === '"') quoted = true;
      else if (c === '(') depth++;
      else if (c === ')') depth = Math.max(0, depth - 1);
      else if (/\s/.test(c) && !depth) { if (cur) out.push(cur); cur = ''; continue; }
      cur += c;
    }
    if (cur) out.push(cur);
    return out;
  }
  function isOr(t) { return t.toLowerCase() === 'or'; }
  function apply() {
    var out = [];
    S.terms.forEach(function (x) { if (x.on && !(isOr(x.t) && (!out.length || isOr(out[out.length - 1])))) out.push(x.t); });
    while (out.length && isOr(out[out.length - 1])) out.pop();
    S.q = out.join(' ');
    remember(); drawTerms(); refresh(); keepView(true);
  }
  function setQ(q) { S.terms = split(q).map(function (t) { return { t: t, on: true }; }); apply(); }
  function hasTerm(t) { return S.terms.some(function (x) { return x.on && x.t === t; }); }
  function dropTerms(test) { S.terms = S.terms.filter(function (x) { return !test(x.t); }); }
  function addTerms(list) {
    list.forEach(function (t) {
      var neg = t[0] === '-' ? t.slice(1) : '-' + t;
      dropTerms(function (x) { return x === t || x === neg; });
      S.terms.push({ t: t, on: true });
    });
    apply();
  }
  function toggleTerm(t, on) {
    if (on === undefined ? !hasTerm(t) : on) addTerms([t]);
    else { dropTerms(function (x) { return x === t; }); apply(); }
  }
  function addTerm(key, value, negate) { addTerms([(negate ? '-' : '') + key + ':' + quote(value)]); }
  function moveTerm(from, to) {
    if (from < 0) return;
    var x = S.terms.splice(from, 1)[0];
    S.terms.splice(to > from ? to - 1 : to, 0, x);
    dragFrom = -1; apply();
  }
  var HINT = $('q').placeholder;
  function drawTerms() {
    var box = $('terms');
    box.textContent = '';
    $('q').placeholder = S.terms.length ? '' : HINT;
    S.terms.forEach(function (x, i) {
      var chip = el('span', 'term' + (x.on ? '' : ' off')), text = el('span', '', x.t), del = el('button', '', '\u00d7');
      function side(ev) { var r = chip.getBoundingClientRect(); return ev.clientX >= r.left + r.width / 2; }
      chip.draggable = true;
      chip.title = x.t;
      text.addEventListener('click', function () { x.on = !x.on; apply(); });
      del.addEventListener('click', function () { S.terms.splice(i, 1); apply(); });
      chip.addEventListener('dragstart', function (ev) { dragFrom = i; ev.dataTransfer.effectAllowed = 'move'; ev.dataTransfer.setData('text/plain', x.t); });
      chip.addEventListener('dragover', function (ev) { if (dragFrom < 0) return; ev.preventDefault(); chip.classList.toggle('after', side(ev)); chip.classList.toggle('before', !side(ev)); });
      chip.addEventListener('dragleave', function () { chip.classList.remove('before', 'after'); });
      chip.addEventListener('drop', function (ev) { ev.preventDefault(); moveTerm(dragFrom, i + (side(ev) ? 1 : 0)); });
      chip.addEventListener('dragend', function () { dragFrom = -1; });
      chip.appendChild(text); chip.appendChild(del); box.appendChild(chip);
    });
  }

  function VList(box, rowH, load, draw) {
    this.box = box; this.space = box.querySelector('.space'); this.rows = box.querySelector('.rows');
    this.rowH = rowH; this.load = load; this.draw = draw; this.total = 0; this.pages = {}; this.waits = {}; this.gen = 0; this.sel = -1; this.cur = -1; this.first = 0;
    var self = this;
    box.addEventListener('scroll', function () { self.paint(); });
    window.addEventListener('resize', function () { self.paint(); });
  }
  VList.PAGE = 200; VList.MAXH = 12e6;
  VList.prototype.reset = function () {
    this.gen++; this.pages = {}; this.waits = {}; this.total = 0; this.cur = -1; this.box.scrollTop = 0; this.rows.textContent = ''; this.fetch(0);
  };
  VList.prototype.fetch = function (page) {
    if (this.waits[page]) return this.waits[page];
    if (this.pages[page]) return Promise.resolve();
    var self = this, gen = this.gen;
    this.pages[page] = 'wait';
    return (this.waits[page] = this.load(page * VList.PAGE, VList.PAGE).then(function (res) {
      if (gen !== self.gen) return;
      delete self.waits[page];
      self.pages[page] = res.rows; self.total = res.total; self.paint();
      if (self.onTotal) self.onTotal(res);
    }).catch(function (e) { if (gen === self.gen) { delete self.waits[page]; delete self.pages[page]; if (self.onError) self.onError(e); } }));
  };
  VList.prototype.at = function (i) {
    var rows = this.pages[Math.floor(i / VList.PAGE)];
    return rows && rows !== 'wait' ? rows[i % VList.PAGE] : null;
  };
  VList.prototype.show = function (i) {
    var box = this.box, h = box.clientHeight, top = i * this.rowH;
    if (this.total * this.rowH <= VList.MAXH) {
      if (top < box.scrollTop) box.scrollTop = top;
      else if (top + this.rowH > box.scrollTop + h) box.scrollTop = top + this.rowH - h;
      return;
    }
    var per = Math.ceil(h / this.rowH) + 1, span = Math.max(1, this.total - per + 1), range = Math.max(1, VList.MAXH - h);
    var first = Math.floor(box.scrollTop / range * span);
    if (i < first) box.scrollTop = (i + 0.5) / span * range;
    else if (i > first + per - 3) box.scrollTop = (i - per + 3.5) / span * range;
  };
  VList.prototype.find = function (isCurrent) {
    for (var page in this.pages) {
      var rows = this.pages[page];
      if (rows === 'wait') continue;
      for (var j = 0; j < rows.length; j++) if (isCurrent(rows[j])) return page * VList.PAGE + j;
    }
    return -1;
  };
  VList.prototype.step = function (isCurrent, delta, then) {
    var self = this, at = this.find(isCurrent), i = at + delta;
    if (at < 0 || i < 0 || i >= this.total) return;
    this.show(i);
    this.fetch(Math.floor(i / VList.PAGE)).then(function () { var r = self.at(i); if (r) then(r); });
  };
  VList.prototype.paint = function () {
    var h = this.box.clientHeight, full = this.total * this.rowH, spaceH = Math.min(full, VList.MAXH);
    this.space.style.height = spaceH + 'px';
    var per = Math.ceil(h / this.rowH) + 1;
    var top = this.box.scrollTop, first;
    if (full <= VList.MAXH) first = Math.floor(top / this.rowH);
    else first = Math.floor(top / Math.max(1, spaceH - h) * Math.max(0, this.total - per + 1));
    first = Math.max(0, Math.min(first, Math.max(0, this.total - per + 1)));
    this.first = first;
    this.rows.style.top = (full <= VList.MAXH ? first * this.rowH : top) + 'px';
    this.rows.textContent = '';
    for (var i = first; i < Math.min(this.total, first + per); i++) {
      var page = Math.floor(i / VList.PAGE), rows = this.pages[page];
      if (!rows) { this.fetch(page); continue; }
      if (rows === 'wait') continue;
      var node = this.draw(rows[i - page * VList.PAGE], i);
      this.rows.appendChild(node);
    }
  };

  function fp(i, name) { return { k: name, t: name, w: 120, f: function (r) { return r[i]; }, sort: name, off: name !== 'ja4' }; }
  var FPCOL = { ja4: 15, ja3: 16, ja4s: 17, ja3s: 18, ja4h: 19, ja4x: 20, ja4t: 21, ja4ts: 22, ja4ssh: 23, hassh: 37, hasshs: 38 };
  var COLS = [
    { k: 'stream', t: 'stream', w: 62, f: function (r) { return r[0]; }, sort: 'stream', num: 1 },
    { k: 'time', t: 'time', w: 96, clock: 1, f: function (r) { return fClock(r[1], true); }, tip: function (r) { return fUtc(r[1]); }, sort: 'time' },
    { k: 'client', t: 'client', w: 138, sort: 'client', f: function (r) { return flag(r[35]) + r[2]; }, cls: function (r) { return 'k' + r[28]; } },
    { k: 'cport', t: 'cport', w: 52, f: function (r) { return r[3] || ''; }, sort: 'cport', num: 1, off: 1 },
    { k: 'server', t: 'server', w: 138, sort: 'server', f: function (r) { return flag(r[36]) + r[4]; }, cls: function (r) { return 'k' + r[29]; } },
    { k: 'port', t: 'port', w: 48, f: function (r) { return r[5] || ''; }, sort: 'port', num: 1 },
    { k: 'name', t: 'name', w: 164, sort: 'name', f: function (r) { return r[6]; }, cls: function (r) { return borrowed(r) ? 'dim' : ''; }, tip: fromDns },
    { k: 'flags', t: 'flags', w: 152, flags: 1 },
    { k: 'svc', t: 'proto', w: 88, sort: 'svc', f: function (r) { return r[8] || r[7]; } },
    { k: 'cc', t: 'cc', w: 48, sort: 'cc', f: function (r) { return flag(r[9]) + r[9]; } },
    { k: 'up', t: 'up', w: 62, f: function (r) { return fBytes(r[10]); }, tip: function (r) { return exactBytes(r[10]); }, sort: 'up', num: 1 },
    { k: 'down', t: 'down', w: 62, f: function (r) { return fBytes(r[11]); }, tip: function (r) { return exactBytes(r[11]); }, sort: 'down', num: 1 },
    { k: 'pkts', t: 'pkts', w: 50, f: function (r) { return fCount(r[12]); }, tip: eachWay, sort: 'pkts', num: 1 },
    { k: 'dur', t: 'dur', w: 50, f: function (r) { return fDur(r[13]); }, sort: 'dur', num: 1 },
    { k: 'tls', t: 'tls', w: 52, sort: 'tls', f: function (r) { return tlsText(r[14]); }, off: 1 },
    { k: 'tun', t: 'tunnel', w: 130, sort: 'tun', f: function (r) { return r[31]; }, off: 1 },
    { k: 'vlan', t: 'vlan', w: 46, sort: 'vlan', f: function (r) { return r[32] || ''; }, num: 1, off: 1 },
    { k: 'tid', t: 'tunnel id', w: 76, sort: 'tid', f: function (r) { return r[39] ? r[39] - 1 : ''; }, num: 1, off: 1 },
    fp(15, 'ja4'), fp(16, 'ja3'), fp(17, 'ja4s'), fp(18, 'ja3s'), fp(19, 'ja4h'), fp(20, 'ja4x'), fp(21, 'ja4t'), fp(22, 'ja4ts'), fp(23, 'ja4ssh'),
    fp(37, 'hassh'), fp(38, 'hasshs')
  ];
  var GCOLS = [
    { t: '', group: 1, w: 300, f: function (r) { return flag(r[8]) + (r[0] || '–'); }, sort: 'value' }, { t: '', w: 190, f: function (r) { return r[7]; }, dim: 1 },
    { t: 'streams', w: 64, f: function (r) { return fCount(r[1]); }, tip: function (r) { return exactCount(r[1]); }, sort: 'flows', num: 1 },
    { t: 'bytes', w: 74, f: function (r) { return fBytes(r[2]); }, tip: function (r) { return exactBytes(r[2]); }, sort: 'bytes', num: 1 },
    { t: 'pkts', w: 64, f: function (r) { return fCount(r[3]); }, tip: function (r) { return exactCount(r[3]); }, sort: 'pkts', num: 1 },
    { t: 'clients', w: 60, f: function (r) { return r[4]; }, sort: 'clients', num: 1 },
    { t: 'servers', w: 60, f: function (r) { return r[9]; }, sort: 'servers', num: 1 },
    { t: 'first', w: 78, clock: 1, f: function (r) { return fClock(r[5]); }, sort: 'time' }, { t: 'last', w: 78, clock: 1, f: function (r) { return fClock(r[6]); } }
  ];
  var ICOLS = [
    { t: 'kind', w: 60, f: function (r) { return r[0]; }, sort: 'kind', dim: 1 }, { t: 'item', w: 400, f: function (r) { return r[1]; }, sort: 'item' },
    { t: 'detail', w: 250, f: function (r) { return r[2]; }, sort: 'detail', dim: 1 },
    { t: 'client', w: 130, f: function (r) { return r[5]; }, sort: 'client' }, { t: 'server', w: 130, f: function (r) { return r[6]; }, sort: 'server' },
    { t: 'time', w: 78, clock: 1, f: function (r) { return fClock(r[4]); }, sort: 'time' }
  ];
  var PICKED = {};
  try { (JSON.parse(localStorage.getItem('trawl-cols')) || []).forEach(function (c) { COLS.forEach(function (x) { if (x.k === c[0]) { x.off = !c[1]; PICKED[x.k] = 1; } }); }); } catch (e) { }
  var HCOLS = [
    { t: 'time', w: 96, clock: 1, f: function (r) { return fClock(r[1], true); } }, { t: 'client', w: 130, f: function (r) { return r[2]; } },
    { t: 'server', w: 130, f: function (r) { return r[3]; } }, { t: 'at', w: 56, num: 1, f: function (r) { return r[11] ? 'dec' : r[4] + (r[6] ? '…' : ''); } },
    { t: 'match', w: 640, draw: function (d, r) { d.appendChild(el('span', 'm0', r[7])); d.appendChild(el('span', 'm1', r[8])); d.appendChild(el('span', 'm0', r[9])); } }
  ];
  var SCOLS = [
    { t: 'kind', w: 64, f: function (r) { return r[0]; }, sort: 'kind', dim: 1 }, { t: 'shared', w: 560, f: function (r) { return r[1]; }, sort: 'value' },
    { t: 'A', w: 76, num: 1, f: function (r) { return fCount(r[2]); }, sort: 'a' }, { t: 'B', w: 76, num: 1, f: function (r) { return fCount(r[3]); }, sort: 'b' }
  ];
  var CCOLS = [
    { t: 'client', w: 166, sort: 'client', f: function (r) { return flag(r[11]) + r[0]; } },
    { t: 'server', w: 166, sort: 'server', f: function (r) { return flag(r[12]) + r[1]; } },
    { t: 'port', w: 52, num: 1, sort: 'port', f: function (r) { return r[2] || ''; } },
    { t: 'proto', w: 96, sort: 'svc', f: function (r) { return r[3]; } }, { t: 'name', w: 190, sort: 'name', f: function (r) { return r[4]; } },
    { t: 'flags', w: 152, flags: 1, carried: 1 },
    { t: 'streams', w: 64, num: 1, sort: 'streams', f: function (r) { return fCount(r[5]); }, tip: function (r) { return exactCount(r[5]); } },
    { t: 'up', w: 68, num: 1, sort: 'up', f: function (r) { return fBytes(r[6]); }, tip: function (r) { return exactBytes(r[6]); } },
    { t: 'down', w: 68, num: 1, sort: 'down', f: function (r) { return fBytes(r[7]); }, tip: function (r) { return exactBytes(r[7]); } },
    { t: 'pkts', w: 58, num: 1, sort: 'pkts', f: function (r) { return fCount(r[8]); }, tip: function (r) { return exactCount(r[8]); } },
    { t: 'first', w: 78, clock: 1, sort: 'time', f: function (r) { return fClock(r[9]); } }, { t: 'last', w: 78, clock: 1, f: function (r) { return fClock(r[10]); } }
  ];
  var VIEWS = { items: ICOLS, hits: HCOLS, shared: SCOLS, conv: CCOLS };
  function wide() { return S.group === 'items'; }
  function special() { return !!VIEWS[S.group]; }
  function shown() {
    if (S.group === 'conv') return CCOLS.filter(function (c) { return S.convFlags || !c.carried; });
    return VIEWS[S.group] || (S.group ? GCOLS : COLS.filter(function (c) { return !c.off; }));
  }
  function wideOf(c) { return c.w + (c.clock && S.days ? DATED : 0) + 'px'; }

  function home() { return { sort: wide() ? 'time' : S.group === 'shared' ? 'kind' : 'bytes', desc: !special() || S.group === 'conv' }; }
  function homeOrder() { var h = home(); S.sort = h.sort; S.desc = h.desc; }
  function sameHit(r, h) { return !!h && S.view === 'stream' && r[4] === h[4] && r[5] === h[5] && r[10] === h[10] && r[12] === h[12]; }
  function isOpen(r) { return wide() ? r[3] === S.flow : S.group === 'hits' ? r[10] === S.flow && (r[11] ? sameHit(r, S.hit) : r[0] === S.frame) : !S.group && r[0] === S.flow; }
  function colOf(cell) { return shown()[Array.prototype.indexOf.call(cell.parentNode.children, cell)]; }
  function sortedBy(c) { return !!c.sort && (c.sort === S.sort || (S.sort === 'bytes' && (c.sort === 'up' || c.sort === 'down'))); }
  function tagsOf(bits, period) {
    return FLAGS.filter(function (f) { return bits & f[0]; }).map(function (f) { return { name: f[1], text: f[1] === 'beacon' && period ? 'beacon ' + fDur(period) : f[1] }; });
  }
  function tags(r) { return tagsOf(r[24], r[25]); }
  function tagsIn(c, r) { return c.carried ? tagsOf(r[15], r[14]) : tags(r); }
  function drawHead() {
    var head = $('ghead');
    head.textContent = '';
    shown().forEach(function (c) {
      var d = el('div', c.num ? 'num' : '', (c.group ? S.group : c.t) + (sortedBy(c) ? (S.desc ? ' ↓' : ' ↑') : ''));
      d.style.width = wideOf(c);
      if (c.sort) {
        d.dataset.sort = c.sort;
        if (sortedBy(c)) { d.classList.add('sorted'); if (c.sort !== S.sort) d.title = 'up + down'; }
        d.addEventListener('click', function () {
          if (S.sort !== c.sort) { S.sort = c.sort; S.desc = !!c.num; }
          else if (S.desc === !!c.num) S.desc = !S.desc;
          else homeOrder();
          clearSel(); drawHead(); table.reset(); keepView(false);
        });
      }
      head.appendChild(d);
    });
  }
  function drawRow(r, i) {
    var row = el('div', 'row');
    row._r = r;
    if (isOpen(r)) row.classList.add('sel');
    if (i === table.cur) row.classList.add('cur');
    if (S.group && !special() && SEL['g|' + r[0]]) row.classList.add('cs');
    shown().forEach(function (c, n) {
      var d = el('div', (c.num ? 'num ' : '') + (c.dim ? 'dim ' : '') + (c.cls ? c.cls(r) : ''));
      d.style.width = wideOf(c);
      if (i === table.cur && n === S.col) d.classList.add('cur');
      if (c.k) { d.dataset.c = c.k; if (SEL[r[0] + '|' + c.k]) d.classList.add('cs'); }
      if (c.flags) {
        tagsIn(c, r).forEach(function (f) {
          var t = el('span', 'tag' + (HOT[f.name] ? ' hot' : ''), f.text);
          t.title = WHY[f.name] || '';
          t.addEventListener('click', function (ev) { ev.stopPropagation(); toggleTerm('is:' + f.name, true); });
          d.appendChild(t);
        });
      } else if (c.draw) c.draw(d, r);
      else d.textContent = c.f(r);
      row.appendChild(d);
    });
    row.addEventListener('click', function (ev) {
      var cell = ev.target.closest('[data-c]'), k = S.group ? S.group : cell ? cell.dataset.c : '';
      if (!special() && (ev.metaKey || ev.ctrlKey || ev.shiftKey) && k && k !== 'flags') { pickCell(r, k, i, ev.shiftKey); return; }
      openRow(r, i);
    });
    return row;
  }
  function openRow(r, i) {
    table.cur = i;
    if (wide()) { api('flow', { id: r[3] }).then(function (res) { S.view = 'items'; S.keys = ''; selectFlow(res.row); table.show(i); }); return; }
    if (S.group === 'hits' && r[11]) { api('flow', { id: r[10] }).then(function (res) { S.view = 'stream'; S.keys = ''; selectFlow(res.row, undefined, r); table.show(i); }); return; }
    if (S.group === 'hits') { api('flow', { id: r[10] }).then(function (res) { S.view = 'packets'; S.keys = 'packets'; selectFlow(res.row, r[0]); table.show(i); }); return; }
    if (S.group === 'shared') { if (r[4]) { flowsView(); addTerms(split(r[4])); } return; }
    if (S.group === 'conv') { openConv(r); return; }
    clearSel();
    if (S.group) { drill(r); return; }
    S.keys = 'flows'; selectFlow(r); table.show(i);
  }
  function moveCursor(d) {
    var from = table.cur >= 0 ? table.cur : table.find(isOpen), i = from < 0 ? table.first : from + d;
    if (i < 0 || i >= table.total) return;
    $('gbody').classList.add('keys');
    table.cur = i; table.show(i);
    table.fetch(Math.floor(i / VList.PAGE)).then(function () {
      var r = table.at(i);
      if (!r || table.cur !== i) return;
      if (S.keys === 'flows' && !S.group && S.flow >= 0) openRow(r, i); else table.paint();
    });
  }
  function cursorCell() {
    var row = $('gbody').querySelector('.row.cur');
    return row ? row.children[Math.min(S.col, row.children.length - 1)] : null;
  }
  function moveCell(d) {
    if (!cursorCell()) return;
    S.col = Math.max(0, Math.min(S.col + d, shown().length - 1));
    $('gbody').classList.add('keys');
    table.paint();
    cursorCell().scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }
  function cellMenu() {
    var cell = cursorCell();
    if (!cell) return;
    var at = cell.getBoundingClientRect();
    cell.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: at.left + 8, clientY: at.bottom }));
    if (!ctx.hidden) menuStep(1);
  }
  function setList(g) {
    S.group = g; $('group').value = g; homeOrder(); $('cols').hidden = !!g; $('colmenu').hidden = true; clearSel();
    S.back = null; S.kind = ''; stopping = false; showBack();
    $('gmsg').hidden = true; $('ginfo').textContent = ''; $('ginfo').title = ''; $('err').textContent = ''; clearTimeout(wideTimer);
  }
  function flowsView() { setList(''); drawHead(); }
  function showBack() {
    var b = $('back');
    b.hidden = !S.back && !S.kind;
    if (S.kind) b.textContent = '\u2039 all kinds';
    else if (S.back) b.textContent = '\u2039 ' + (S.back.group === 'conv' ? 'conversations' : 'by ' + S.back.group);
  }
  function listed(g) { return Array.prototype.some.call($('group').options, function (o) { return o.value === g; }); }
  function groupBy(g) {
    if (!listed(g)) return;
    $('group').value = g; $('group').dispatchEvent(new Event('change'));
  }
  function drill(r) {
    var by = S.group, v = r[0], from = { group: by, sort: S.sort, desc: S.desc };
    if (v === '' || v === undefined) return;
    flowsView();
    from.terms = [groupTerm(by, v)]; S.back = from;
    toggleTerm(from.terms[0], true);
  }
  function openConv(r) {
    var from = { group: 'conv', sort: S.sort, desc: S.desc, terms: split(r[13]) };
    flowsView();
    S.sort = 'time'; S.desc = false; S.back = from; drawHead();
    addTerms(from.terms);
    if (r[5] === 1) api('flows', { q: S.q, sort: 'time', desc: 0, offset: 0, limit: 2 }).then(function (res) {
      if (S.back === from && res.rows.length === 1) { S.keys = 'flows'; selectFlow(res.rows[0]); }
    }).catch(function () { });
  }
  var table = new VList($('gbody'), 21, function (offset, limit) {
    var p = { q: S.q, sort: S.sort, desc: S.desc ? 1 : 0, offset: offset, limit: limit };
    var call;
    if (wide()) { p.go = S.wideGo ? 1 : 0; p.kind = S.kind || undefined; return api('wide', p).then(wideState); }
    if (S.group === 'shared') return api('shared', p).then(sharedState);
    if (S.group === 'hits') call = api('hits', p).then(hitsState);
    else if (S.group === 'conv') call = api('convs', p).then(convState);
    else if (S.group) { p.by = S.group; call = api('groups', p); }
    else call = api('flows', p);
    return call.then(function (res) {
      if (S.group !== 'hits' || res.total) $('gmsg').hidden = true;
      if (!S.group) $('ginfo').textContent = res.warning || '';
      return res;
    });
  }, drawRow);
  function note(text, button, run) {
    var box = $('gmsg');
    box.textContent = ''; box.hidden = false; box.title = ''; box.classList.remove('stop');
    box.appendChild(el('span', '', text));
    if (button) { var b = el('button', '', button); b.addEventListener('click', run); box.appendChild(b); }
  }
  function convState(res) {
    var carried = res.rows.length ? res.rows[0].length > 15 : S.convFlags;
    if (carried !== S.convFlags) { S.convFlags = carried; drawHead(); }
    return res;
  }
  function hitsState(res) {
    if (!res.total) note(/(^|[\s(])(find|text|hex|bits|b64|re):/.test(S.q) ? 'no hits' : 'add a search term: find:"text"  hex:"de ad ?? ef"  bits:"1101xxxx"  re:"/regex/"');
    $('ginfo').textContent = [res.warning, res.cut ? 'more hits than are listed' : ''].filter(Boolean).join('  ');
    return res;
  }
  function sharedState(res) {
    if (res.state === 'none') { note('nothing to compare with yet', 'open a second capture', function () { S.slot = 1; api('status').then(function (st) { pick(st, ''); }); }); $('ginfo').textContent = ''; return res; }
    $('gmsg').hidden = true;
    var parts = [];
    for (var k in res.score) { var v = res.score[k], all = v[1] + v[2] - v[0]; if (v[0]) parts.push(k + ' ' + Math.round(100 * v[0] / all) + '%'); }
    $('ginfo').textContent = parts.join('  ') + (res.cut ? '  (list cut)' : '');
    $('ginfo').title = 'share of each kind that both captures have\n' + parts.join('\n');
    return res;
  }
  var wideTimer = 0;
  function nothing(res) {
    if (!res.flows) return 'no sessions with something to extract';
    var found = !S.kind ? 'nothing found' : S.kind[0] === '-' ? 'only ' + S.kind.slice(1) : 'no ' + S.kind;
    return found + ' in ' + many(res.flows, 'session');
  }
  function wideState(res) {
    var box = $('gmsg');
    clearTimeout(wideTimer);
    box.textContent = '';
    box.hidden = res.state === 'done' && res.total > 0;
    if (res.state === 'ask') {
      box.appendChild(el('span', '', many(res.flows, 'session') + ', ' + many(res.packets, 'packet') + ' to read'));
      var go = el('button', '', 'extract'); go.addEventListener('click', function () { S.wideGo = true; table.reset(); }); box.appendChild(go);
    } else if (res.state === 'run') {
      box.appendChild(el('span', '', 'reading ' + fCount(res.done) + ' / ' + many(res.flows, 'session')));
      var stop = el('button', '', 'stop'); stop.addEventListener('click', function () { api('wide_cancel', {}, true); }); box.appendChild(stop);
      wideTimer = setTimeout(function () { if (wide()) table.reset(); }, 400);
    } else if (!res.total) box.appendChild(el('span', '', nothing(res)));
    if (res.cut) $('err').textContent = 'list cut';
    else if (res.stopped) $('err').textContent = 'stopped early';
    return res;
  }
  var pendTimer = 0, stopping = false;
  function named(term, message) {
    var t = term.replace(/^-/, ''), key = t.split(/[:<>=]/)[0], value = t.slice(key.length).replace(/^[:<>=]+/, '');
    return message.indexOf(t) === 0 || message.slice(-t.length) === t || message.indexOf('unknown key: ' + key + ',') === 0 ||
      message === 'unknown key: ' + key || (!!value && message.slice(-value.length - 2) === ': ' + value);
  }
  function blame(message) {
    Array.prototype.forEach.call($('terms').children, function (chip, i) { chip.classList.toggle('bad', S.terms[i].on && named(S.terms[i].t, message)); });
  }
  function searching() { return !$('gmsg').hidden && $('gmsg').classList.contains('stop'); }
  function stopSearch() {
    stopping = true; clearTimeout(pendTimer); note('stopping');
    api('cancel', {}, true).then(function () { table.reset(); });
  }
  $('gmsg').addEventListener('click', function (ev) { if (searching() && ev.target.tagName !== 'BUTTON') stopSearch(); });
  table.onError = function (e) {
    if (e.pending) {
      var p = e.pending;
      if (stopping) { pendTimer = setTimeout(function () { if (stopping) stopSearch(); }, 300); return; }
      note((p.what === 'comparing' ? 'comparing ' : 'searching ') + (p.what === 'decrypted' ? 'decrypted ' + p.done + ' of ' + p.total : (p.total ? Math.floor(100 * p.done / p.total) + '%' : '') + (p.what === 'comparing' ? '' : '  ' + p.what)));
      $('gmsg').classList.add('stop'); $('gmsg').title = 'stop';
      clearTimeout(pendTimer);
      pendTimer = setTimeout(function () { table.reset(); rest(); }, 300);
      return;
    }
    stopping = false;
    if (/: stopped$/.test(e.message)) { note('stopped'); return; }
    $('gmsg').hidden = true;
    $('err').textContent = e.message; $('fbox').classList.add('bad'); blame(e.message);
  };
  $('gbody').addEventListener('scroll', function () { $('ghead').scrollLeft = $('gbody').scrollLeft; });
  $('gbody').addEventListener('mouseover', function (ev) {
    var cell = ev.target.closest('.row > div');
    if (!cell || cell.title) return;
    var c = colOf(cell), r = cell.parentNode._r, whole = '';
    if (cell.scrollWidth > cell.clientWidth) whole = c.flags ? tagsIn(c, r).map(function (f) { return f.text; }).join('  ') : cell.textContent;
    cell.title = [whole, c.tip ? c.tip(r) : ''].filter(Boolean).join('  ');
  });

  var ctx = $('ctx');
  function esc(v) { return String(v).replace(/[\\",]/g, '\\$&'); }
  function wrap(v) { return /[\s()"\\]/.test(v) ? '"' + v + '"' : v; }
  function quote(v) { return wrap(esc(v)); }
  function exact(key, v) { return key + ':' + wrap('=' + esc(v)); }
  function oneDay() { return S.summary.last - S.summary.first < DAY - 2 * NEAR; }
  function ofDay(at, step) {
    var d = new Date(at), out = p2(d.getHours()) + ':' + p2(d.getMinutes());
    if (step < 60000) out += ':' + p2(d.getSeconds());
    return step < 1000 ? out + '.' + ('00' + d.getMilliseconds()).slice(-3) : out;
  }
  function moment(ts, up, step) {
    var clock = oneDay(), at = Math.max(0, ts - (clock ? 0 : S.summary.first)) * 1000 / (step || 1);
    at = (up ? Math.ceil(at) : Math.floor(at)) * (step || 1);
    return clock ? ofDay(at, step || 1) : String(at / 1000);
  }
  function between(lo, hi, step) { return 't:' + moment(lo, false, step) + '-' + moment(hi, true, step); }
  function ms(v, up) { return (up ? Math.ceil(v * 1000) : Math.floor(v * 1000)) / 1000; }
  function ipTerms(side, ip) {
    if (!ip) return [];
    var out = [side + ':' + ip, '-' + side + ':' + ip, 'ip:' + ip, '-ip:' + ip], m = /^(\d+\.\d+\.\d+)\.\d+$/.exec(ip);
    if (m) out.push('ip:' + m[1] + '.0/24', '-ip:' + m[1] + '.0/24');
    return out;
  }
  function cmp(key, v) { return [key + ':' + v, '-' + key + ':' + v, key + '>' + v, key + '<' + v]; }
  function span(key, lo, hi) { if (hi === undefined) hi = lo; return [key + '>=' + lo, key + '<=' + hi, key + '>' + hi, key + '<' + lo]; }
  var EXACT = { name: 1, svc: 1, tun: 1, ja4: 1, ja3: 1, ja4s: 1, ja3s: 1, ja4h: 1, ja4x: 1, ja4t: 1, ja4ts: 1, ja4ssh: 1, hassh: 1, hasshs: 1 };
  function groupTerm(by, v) {
    if (EXACT[by]) return exact(by, v);
    if (by === 'port') return 'dport:' + v;
    return by + ':' + quote(v);
  }
  function cellTerms(k, r) {
    var out, v;
    switch (k) {
      case 'time': return ['t>' + moment(r[1]), 't<' + moment(r[1], true), between(r[1] - 1, r[1] + 1, 1000), between(r[1] - NEAR, r[1] + NEAR, 60000)];
      case 'stream': return ['stream:' + r[0], '-stream:' + r[0]];
      case 'client': return ipTerms('client', r[2]);
      case 'server': return ipTerms('server', r[4]);
      case 'cport': return r[3] ? cmp('cport', r[3]) : [];
      case 'port': return r[5] ? cmp('port', r[5]) : [];
      case 'name':
        if (!r[6]) return [];
        out = [exact('name', r[6]), '-' + exact('name', r[6])]; v = r[6].split('.');
        if (v.length > 2) out.push('name:' + quote('*.' + v.slice(-2).join('.')), '-name:' + quote('*.' + v.slice(-2).join('.')));
        return out;
      case 'svc': v = r[8] || r[7]; return v ? [groupTerm('svc', v), '-' + groupTerm('svc', v)] : [];
      case 'cc': return r[9] ? ['cc:' + r[9], '-cc:' + r[9]] : [];
      case 'up': return span('up', r[10]);
      case 'down': return span('down', r[11]);
      case 'pkts': return span('pkts', r[12]);
      case 'dur': return span('dur', ms(r[13]), ms(r[13], true));
      case 'tls': v = tlsText(r[14]); return v ? ['tls:' + v, '-tls:' + v, 'tls<' + v, 'tls>' + v] : [];
      case 'tun':
        if (!r[31]) return [];
        out = [groupTerm('tun', r[31]), '-' + groupTerm('tun', r[31]), 'tun:' + r[31].split(/[ \/]/)[0], '-is:tunnel'];
        if (r[33]) out.push('tun:' + r[33], 'tun:' + r[34]);
        return out;
      case 'vlan': return r[32] ? cmp('vlan', r[32]) : [];
      case 'tid': return r[39] ? ['tid:' + (r[39] - 1), '-tid:' + (r[39] - 1)] : [];
      case 'end': return r[44] ? ['end:' + r[44], '-end:' + r[44]] : [];
      case 'retr': return span('retr', r[43]);
      case 'flags':
        out = [];
        FLAGS.forEach(function (f) { if (r[24] & f[0]) out.push('is:' + f[1], '-is:' + f[1]); });
        return out;
    }
    v = r[FPCOL[k]];
    if (!v) return [];
    out = [exact(k, v), '-' + exact(k, v)];
    if (v.indexOf('_') > 0 && k.indexOf('ja4') === 0 && k !== 'ja4t' && k !== 'ja4ts') out.push(k + ':' + v.split('_')[0] + '_*', '-' + k + ':' + v.split('_')[0] + '_*');
    return out;
  }
  var RAW = { time: function (r) { return fDate(r[1]); }, up: function (r) { return r[10]; }, down: function (r) { return r[11]; }, pkts: function (r) { return r[12]; }, dur: function (r) { return r[13]; } };
  var GROUPABLE = { client: 1, server: 1, name: 1, svc: 1, port: 1, cc: 1, tls: 1, tun: 1, tid: 1, vlan: 1, ja4: 1, ja3: 1, ja4s: 1, ja3s: 1, ja4h: 1, ja4x: 1, ja4t: 1, ja4ts: 1, ja4ssh: 1, hassh: 1, hasshs: 1 };
  var SEL = {}, anchor = null;
  function clearSel() { SEL = {}; anchor = null; }
  function selKey(r, k) { return S.group ? 'g|' + r[0] : r[0] + '|' + k; }
  function pickCell(r, k, i, extend) {
    if (S.group && (r[0] === '' || r[0] === undefined)) return;
    if (extend && anchor && anchor.k === k) {
      var lo = Math.min(anchor.i, i), hi = Math.min(Math.max(anchor.i, i), lo + 999), waits = [];
      for (var pg = Math.floor(lo / VList.PAGE); pg <= Math.floor(hi / VList.PAGE); pg++) waits.push(table.fetch(pg));
      Promise.all(waits).then(function () {
        for (var j = lo; j <= hi; j++) { var rr = table.at(j); if (rr) SEL[selKey(rr, k)] = { k: k, r: rr }; }
        table.paint();
      });
      return;
    } else {
      var key = selKey(r, k);
      if (SEL[key]) delete SEL[key]; else SEL[key] = { k: k, r: r };
      anchor = { k: k, i: i };
    }
    table.paint();
  }
  var VALUE = { client: function (r) { return r[2]; }, server: function (r) { return r[4]; }, cport: function (r) { return r[3]; }, port: function (r) { return r[5]; },
    name: function (r) { return r[6]; }, svc: function (r) { return r[8] || r[7]; }, cc: function (r) { return r[9]; }, tls: function (r) { return tlsText(r[14]); },
    tun: function (r) { return r[31]; }, vlan: function (r) { return r[32]; }, stream: function (r) { return String(r[0]); }, tid: function (r) { return r[39] ? String(r[39] - 1) : ''; } };
  var RANGE = { time: function (r) { return r[1]; }, up: function (r) { return r[10]; }, down: function (r) { return r[11]; }, pkts: function (r) { return r[12]; }, dur: function (r) { return r[13]; } };
  function listTerm(k, vals) {
    if (EXACT[k]) return k + ':' + wrap(vals.map(function (v) { return '=' + esc(v); }).join(','));
    return (S.group && k === 'port' ? 'dport' : k) + ':' + wrap(vals.map(esc).join(','));
  }
  function selectionTerms() {
    var cols = {}, order = [], parts = [], copy = [];
    Object.keys(SEL).forEach(function (key) { var e = SEL[key]; if (!cols[e.k]) { cols[e.k] = []; order.push(e.k); } cols[e.k].push(e.r); });
    order.forEach(function (k) {
      var rows = cols[k], vals;
      if (!S.group && RANGE[k]) {
        vals = rows.map(RANGE[k]);
        var lo = Math.min.apply(null, vals), hi = Math.max.apply(null, vals);
        if (k === 'time') parts.push(between(lo, hi));
        else if (k === 'dur') parts.push('dur>=' + ms(lo), 'dur<=' + ms(hi, true));
        else parts.push(k + '>=' + lo, k + '<=' + hi);
        copy = copy.concat(vals);
        return;
      }
      vals = rows.map(S.group ? function (r) { return r[0]; } : VALUE[k] || function (r) { return r[FPCOL[k]]; }).filter(function (v, n, all) { return v && all.indexOf(v) === n; });
      if (vals.length) { parts.push(listTerm(k, vals)); copy = copy.concat(vals); }
    });
    return { parts: parts, copy: copy.join('\n') };
  }
  function openMenu(ev, items, copy, group, plain) {
    ev.preventDefault();
    ctx.textContent = '';
    function add(text, run) { var b = el('button', '', text); b.addEventListener('click', run); ctx.appendChild(b); }
    items.forEach(function (t) { if (t.label) add(t.label, t.run); else add(t, function () { toggleTerm(t, true); }); });
    if (items.length && !plain) { ctx.appendChild(el('hr')); add('only ' + (items[0].label || items[0]), function () { setQ(items[0].label || items[0]); }); }
    if (group) add('group by ' + group, function () { groupBy(group); });
    if (copy !== undefined && copy !== '') add('copy', function () { if (navigator.clipboard) navigator.clipboard.writeText(String(copy)); });
    if (!ctx.firstChild) return;
    ctx.hidden = false;
    var r = ctx.getBoundingClientRect();
    ctx.style.left = Math.max(4, Math.min(ev.clientX, window.innerWidth - r.width - 6)) + 'px';
    ctx.style.top = Math.max(4, Math.min(ev.clientY, window.innerHeight - r.height - 6)) + 'px';
  }
  var menuFrom = null;
  function menuStep(d, box) {
    var items = (box || ctx).querySelectorAll('button'), at = Array.prototype.indexOf.call(items, document.activeElement);
    if (!items.length) return;
    if (at < 0) { menuFrom = document.activeElement; at = d > 0 ? -1 : 0; }
    items[(at + d + items.length) % items.length].focus();
  }
  function closeMenu() {
    if (!ctx.hidden && ctx.contains(document.activeElement) && menuFrom) menuFrom.focus();
    ctx.hidden = true;
  }
  function itemTerms(r, name) { return name === 'time' ? cellTerms('time', [r[3], r[4]]) : name === 'client' ? ipTerms('client', r[5]) : name === 'server' ? ipTerms('server', r[6]) : cellTerms('stream', [r[3]]); }
  function onlyKind(kind) { return function () { S.kind = kind; showBack(); table.reset(); }; }
  function kindMenu(ev, kind) { openMenu(ev, [{ label: 'only ' + kind, run: onlyKind(kind) }, { label: 'hide ' + kind, run: onlyKind('-' + kind) }], kind, '', true); }
  document.addEventListener('click', closeMenu);
  window.addEventListener('blur', closeMenu);
  document.addEventListener('scroll', closeMenu, true);
  $('gbody').addEventListener('mousedown', function (ev) { $('gbody').classList.remove('keys'); if (ev.shiftKey || ev.metaKey || ev.ctrlKey) ev.preventDefault(); });
  $('gbody').addEventListener('focus', function (ev) { if (ev.relatedTarget) S.keys = 'flows'; });
  $('gbody').addEventListener('contextmenu', function (ev) {
    var row = ev.target.closest('.row');
    if (!row && ev.button !== 2 && cursorCell()) { ev.preventDefault(); if (ctx.hidden) cellMenu(); }
    if (!row || !row._r) return;
    var r = row._r, cell = ev.target.closest('[data-c]'), k = cell ? cell.dataset.c : '', at = ev.target.closest('.row > div');
    if (wide() && at && colOf(at).t === 'kind') { kindMenu(ev, r[0]); return; }
    if (wide()) {
      var entries = itemTerms(r, at ? colOf(at).t : '');
      if (r[8] >= 0) entries = entries.concat([{ label: 'save', run: function () { save('', { flow: r[3], n: r[8] }); } }]);
      openMenu(ev, entries, at ? at.textContent : r[1], at && GROUPABLE[colOf(at).t] ? colOf(at).t : '');
      return;
    }
    if (S.group === 'hits' && at && colOf(at).clock) { openMenu(ev, cellTerms('time', r), fDate(r[1])); return; }
    if (S.group === 'hits') { openMenu(ev, cellTerms('stream', [r[10]]), r[8]); return; }
    if (S.group === 'shared') { openMenu(ev, r[4] ? [{ label: r[4], run: function () { flowsView(); addTerms(split(r[4])); } }] : [], r[1], '', true); return; }
    if (S.group === 'conv') {
      openMenu(ev, [{ label: r[13], run: function () { openConv(r); } }, { label: '-(' + r[13] + ')', run: function () { addTerms(['-(' + r[13] + ')']); } }],
        r[0] ? r[0] + ' \u2192 ' + r[1] + (r[2] ? ':' + r[2] : '') : r[3], '', true);
      return;
    }
    if (Object.keys(SEL).length > 1 && SEL[selKey(r, S.group || k)]) {
      var sel = selectionTerms(), all = sel.parts.join(' ');
      if (!sel.parts.length) { ev.preventDefault(); return; }
      openMenu(ev, [{ label: all, run: function () { addTerms(sel.parts); } }, sel.parts.length > 1 ? '-(' + all + ')' : '-' + all], sel.copy);
      return;
    }
    if (Object.keys(SEL).length) { clearSel(); table.paint(); }
    if (S.group) {
      if (r[0] === '' || r[0] === undefined) return;
      openMenu(ev, [groupTerm(S.group, r[0]), '-' + groupTerm(S.group, r[0])], r[0]);
    } else openMenu(ev, cellTerms(k, r), RAW[k] ? RAW[k](r) : cell ? cell.textContent : '', GROUPABLE[k] ? k : '');
  });

  (function () {
    var sel = $('group');
    sel.appendChild(new Option('streams', ''));
    sel.appendChild(new Option('conversations', 'conv'));
    ['client', 'server', 'name', 'domain', 'svc', 'port', 'cc', 'proto', 'app', 'tls', 'tun', 'tid', 'vlan', 'ja3', 'ja3s', 'ja4', 'ja4s', 'ja4h', 'ja4x', 'ja4t', 'ja4ts', 'ja4ssh', 'hassh', 'hasshs'].forEach(function (g) { sel.appendChild(new Option('by ' + g, g)); });
    sel.appendChild(new Option('items', 'items'));
    sel.appendChild(new Option('hits', 'hits'));
    sel.appendChild(new Option('shared', 'shared'));
    sel.addEventListener('change', function () { setList(sel.value); drawHead(); table.reset(); keepView(true); });
    var menu = $('colmenu');
    COLS.forEach(function (c) {
      if (!c.t) return;
      var lab = el('label'), box = el('input');
      box.type = 'checkbox'; box.checked = !c.off;
      c.box = box;
      box.addEventListener('change', function () {
        c.off = !box.checked; PICKED[c.k] = 1;
        try { localStorage.setItem('trawl-cols', JSON.stringify(COLS.filter(function (x) { return PICKED[x.k]; }).map(function (x) { return [x.k, !x.off]; }))); } catch (e) { }
        drawHead(); table.paint();
      });
      lab.appendChild(box); lab.appendChild(document.createTextNode(' ' + c.t)); menu.appendChild(lab);
    });
    $('cols').addEventListener('click', function () { menu.hidden = !menu.hidden; });
    $('back').addEventListener('click', function () {
      var b = S.back;
      if (S.kind) { onlyKind('')(); return; }
      if (!b) return;
      S.back = null;
      dropTerms(function (x) { return b.terms.indexOf(x) >= 0; });
      sel.value = b.group; S.group = b.group; S.sort = b.sort; S.desc = b.desc; $('cols').hidden = true; $('colmenu').hidden = true;
      drawHead(); apply();
    });
    $('save').addEventListener('click', function (ev) {
      ev.stopPropagation();
      var view = VIEWS[S.group] ? S.group : S.group ? 'group' : 'flows', items = [];
      function run(kind) {
        return function () {
          $('save').textContent = '\u2026';
          save('', { kind: kind, q: S.q, view: view, by: view === 'group' ? S.group : undefined, sort: S.sort, desc: S.desc ? 1 : 0 }, 'export', function () { $('save').textContent = 'save'; });
        };
      }
      if (S.group !== 'shared') items.push({ label: 'packets as pcap', run: run('pcap') });
      if (!wide()) items.push({ label: 'list as csv', run: run('csv') }, { label: 'list as json', run: run('json') });
      if (!wide() && listed('items')) items.push({ label: 'files', run: function () { groupBy('items'); onlyKind('file')(); } });
      openMenu(ev, items, '', '', true);
    });
  })();

  var TL = { data: null, drag: null };
  function bar(c, x, w, floor, tall, dashed) {
    if (!dashed) { c.fillRect(x, floor - tall, w, tall); return; }
    for (var y = 0; y < tall; y += 4) c.fillRect(x, floor - Math.min(tall, y + 2), w, Math.min(2, tall - y));
  }
  function drawTimeline() {
    var cv = $('tl'), d = TL.data, dpr = window.devicePixelRatio || 1, w = cv.clientWidth, h = cv.clientHeight;
    cv.width = w * dpr; cv.height = h * dpr;
    var c = cv.getContext('2d');
    c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h);
    if (!d || !d.all.length) return;
    var n = d.all.length, max = Math.max.apply(null, d.all) || 1, bw = w / n;
    c.fillStyle = css('--axis');
    for (var i = 0; i < n; i++) { var v = d.all[i] / max * (h - 4); if (v > 0) c.fillRect(i * bw, h - Math.max(1, v), Math.max(1, bw - 0.5), Math.max(1, v)); }
    if (d.match) {
      c.fillStyle = css('--s1');
      for (i = 0; i < n; i++) { v = d.match[i] / max * (h - 4); if (v > 0) bar(c, i * bw, Math.max(1, bw - 0.5), h, Math.max(1.5, v), d.estimate); }
    }
    if (TL.drag) {
      c.fillStyle = css('--sel');
      c.fillRect(Math.min(TL.drag[0], TL.drag[1]), 0, Math.abs(TL.drag[1] - TL.drag[0]), h);
    }
    c.fillStyle = css('--muted'); c.font = '10px system-ui, sans-serif'; c.textBaseline = 'top';
    c.textAlign = 'left'; c.fillText(fClock(d.t0), 4, 2);
    c.textAlign = 'right'; c.fillText(fClock(d.t0 + d.step * n) + '  ' + fBytes(max / d.step * 8).replace('B', 'bit/s'), w - 4, 2);
  }
  (function () {
    var cv = $('tl');
    function x(ev) { return ev.clientX - cv.getBoundingClientRect().left; }
    cv.addEventListener('pointerdown', function (ev) { TL.drag = [x(ev), x(ev)]; cv.setPointerCapture(ev.pointerId); });
    cv.addEventListener('pointermove', function (ev) {
      if (TL.drag) { TL.drag[1] = x(ev); drawTimeline(); return; }
      var d = TL.data;
      if (!d || !d.all.length) return;
      var i = Math.max(0, Math.min(d.all.length - 1, Math.floor(x(ev) / cv.clientWidth * d.all.length)));
      tip(ev, fClock(d.t0 + i * d.step) + '  ' + fBytes(d.all[i]) + (d.match ? '  • ' + (d.estimate ? '≈ ' : '') + fBytes(d.match[i]) : ''));
    });
    cv.addEventListener('pointerleave', function () { $('tip').hidden = true; });
    cv.addEventListener('pointerup', function () {
      var g = TL.drag, d = TL.data; TL.drag = null;
      if (!g || !d || Math.abs(g[1] - g[0]) < 4) { drawTimeline(); return; }
      var span = d.step * d.all.length;
      var a = d.t0 + Math.min(g[0], g[1]) / cv.clientWidth * span, b = d.t0 + Math.max(g[0], g[1]) / cv.clientWidth * span;
      dropTerms(function (t) { return /^-?t(ime)?[:<>=]/.test(t); });
      addTerms([between(a, b, b - S.summary.first < 100 ? 10 : 1000)]);
    });
    cv.addEventListener('dblclick', function () { dropTerms(function (t) { return /^-?t(ime)?[:<>=]/.test(t); }); apply(); });
  })();

  var AX = 1.2;
  var M = { nodes: [], edges: [], pos: {}, sel: {}, k: 1, tx: 0, ty: 0, alpha: 0, raf: 0, moved: false, hover: -1, max: 1, emax: 1 };
  function mapData(g) {
    M.nodes.forEach(function (n) { M.pos[n.id] = [n.x, n.y]; });
    var n = g.nodes.length, golden = Math.PI * (3 - Math.sqrt(5));
    M.max = 1; M.emax = 1;
    g.nodes.forEach(function (nd) { nd.bytes = nd.tx + nd.rx; if (nd.bytes > M.max) M.max = nd.bytes; });
    g.nodes.forEach(function (nd, i) {
      var p = M.pos[nd.id], rr = 34 * Math.sqrt(n) * Math.sqrt((i + 0.5) / n);
      nd.r = 4 + 17 * Math.sqrt(nd.bytes / M.max); if (nd.other) nd.r = Math.max(nd.r, 10);
      nd.x = p ? p[0] : rr * Math.cos(i * golden); nd.y = p ? p[1] : rr * Math.sin(i * golden);
      nd.vx = nd.vy = 0; nd.deg = 0;
    });
    var seen = new Array(n).fill(0);
    M.edges = g.edges.map(function (e, i) {
      var o = { a: e[0], b: e[1], ab: e[2], ba: e[3], bytes: e[2] + e[3] };
      if (i === 0) M.emax = o.bytes || 1;
      o.strong = g.edges.length <= Math.max(30, 1.5 * n) || o.bytes >= M.emax * 0.05 || seen[o.a] < 2 || seen[o.b] < 2;
      seen[o.a]++; seen[o.b]++;
      if (o.strong) { g.nodes[o.a].deg++; g.nodes[o.b].deg++; }
      return o;
    });
    M.nodes = g.nodes; M.hover = -1; M.sel = {};
    M.alpha = 1;
    for (var t = 0; t < 180; t++) tick();
    if (!M.moved) fit();
    heat(0.1);
  }
  function tick() {
    var ns = M.nodes, n = ns.length, a = M.alpha, i, j, p, q, dx, dy, d2, d, f;
    for (i = 0; i < n; i++) {
      p = ns[i];
      for (j = i + 1; j < n; j++) {
        q = ns[j]; dx = q.x - p.x; dy = q.y - p.y; d2 = dx * dx + dy * dy;
        if (d2 > 202500) continue;
        if (d2 < 1e-4) { dx = 0.1 * (i - j); dy = 0.07; d2 = dx * dx + dy * dy; }
        f = (420 + 30 * (p.r + q.r)) * a / d2;
        p.vx -= dx * f; p.vy -= dy * f; q.vx += dx * f; q.vy += dy * f;
        var gap = p.r + q.r + 30;
        if (d2 < gap * gap) { d = Math.sqrt(d2); f = (gap - d) / d * 0.35; p.vx -= dx * f; p.vy -= dy * f; q.vx += dx * f; q.vy += dy * f; }
      }
    }
    M.edges.forEach(function (e) {
      if (!e.strong) return;
      p = ns[e.a]; q = ns[e.b];
      dx = q.x + q.vx - p.x - p.vx; dy = q.y + q.vy - p.y - p.vy; d = Math.sqrt(dx * dx + dy * dy) || 1e-3;
      f = (d - (80 + p.r + q.r)) / d * a * (0.9 / Math.min(Math.max(1, p.deg), Math.max(1, q.deg)) + 0.06);
      var bias = p.deg / (p.deg + q.deg || 1);
      q.vx -= dx * f * bias; q.vy -= dy * f * bias; p.vx += dx * f * (1 - bias); p.vy += dy * f * (1 - bias);
    });
    for (i = 0; i < n; i++) {
      p = ns[i]; f = (p.deg ? 0.034 : 0.12) * a;
      p.vx -= p.x * f; p.vy -= p.y * f;
      if (p.fixed) { p.vx = p.vy = 0; continue; }
      p.vx *= 0.6; p.vy *= 0.6; p.x += p.vx; p.y += p.vy;
    }
    M.alpha += (0 - a) * 0.022;
  }
  function heat(a) {
    M.alpha = Math.max(M.alpha, a);
    if (M.raf) return;
    (function frame() {
      M.raf = 0;
      if (M.alpha > 0.004) { tick(); if (!M.moved) fit(); drawMap(); M.raf = requestAnimationFrame(frame); } else { M.alpha = 0; drawMap(); }
    })();
  }
  function fit() {
    var cv = $('map'), w = cv.clientWidth, h = cv.clientHeight, x0 = 1e9, x1 = -1e9, y0 = 1e9, y1 = -1e9;
    if (!M.nodes.length || !w) return;
    AX = Math.max(0.8, Math.min(1.7, w / h));
    M.nodes.forEach(function (n) { x0 = Math.min(x0, n.x * AX); x1 = Math.max(x1, n.x * AX); y0 = Math.min(y0, n.y); y1 = Math.max(y1, n.y); });
    var px = Math.min(90, w * 0.14);
    M.k = Math.min((w - 2 * px) / Math.max(1, x1 - x0), (h - 80) / Math.max(1, y1 - y0), M.nodes.length < 6 ? 1.3 : 2.2);
    M.tx = w / 2 - M.k * (x0 + x1) / 2; M.ty = (30 + h - 50) / 2 - M.k * (y0 + y1) / 2;
  }
  function nodeColor(n, C) { return n.bad || n.flags & 6 ? C.critical : n.flags & 128 ? C.serious : C[n.kind] || C.special; }
  function drawMap() {
    var cv = $('map'), dpr = window.devicePixelRatio || 1, w = cv.clientWidth, h = cv.clientHeight;
    if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) { cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr); }
    var c = cv.getContext('2d'), k = M.k, ns = M.nodes;
    var C = { internal: css('--s1'), external: css('--s2'), special: css('--special'), critical: css('--critical'), serious: css('--serious'), ink: css('--ink'), ink2: css('--ink2'), page: css('--page') };
    c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h);
    function X(n) { return n.x * AX * k + M.tx; } function Y(n) { return n.y * k + M.ty; }
    c.lineCap = 'round';
    for (var i = M.edges.length - 1; i >= 0; i--) {
      var e = M.edges[i], a = ns[e.a], b = ns[e.b], touch = M.hover === e.a || M.hover === e.b;
      if (!e.strong && !touch) continue;
      var fr = Math.sqrt(e.bytes / M.emax), hot = a.bad || b.bad;
      c.globalAlpha = touch ? 0.9 : hot ? 0.7 : (0.2 + 0.55 * fr) * (M.hover >= 0 ? 0.25 : 1);
      c.strokeStyle = hot ? C.critical : touch ? C.ink : C.ink2;
      c.lineWidth = 0.6 + 5 * fr;
      c.setLineDash(a.other || b.other ? [1.5, 5] : []);
      var x1 = X(a), y1 = Y(a), x2 = X(b), y2 = Y(b), len = Math.hypot(x2 - x1, y2 - y1) || 1;
      c.beginPath(); c.moveTo(x1, y1);
      c.quadraticCurveTo((x1 + x2) / 2 - (y2 - y1) / len * len * 0.1, (y1 + y2) / 2 + (x2 - x1) / len * len * 0.1, x2, y2); c.stroke();
    }
    c.setLineDash([]); c.globalAlpha = 1;
    var placed = [];
    c.textAlign = 'center'; c.textBaseline = 'top'; c.lineJoin = 'round';
    ns.forEach(function (n, i) {
      var x = X(n), y = Y(n), r = Math.max(2.5, n.r * Math.min(1.8, Math.max(0.55, k))), col = nodeColor(n, C);
      n.sr = r;
      c.beginPath(); c.arc(x, y, r, 0, 6.2832);
      if (n.other) { c.fillStyle = C.page; c.fill(); c.setLineDash([3, 3]); c.lineWidth = 1.5; c.strokeStyle = col; c.stroke(); c.setLineDash([]); }
      else {
        c.fillStyle = col; c.fill(); c.lineWidth = 2; c.strokeStyle = C.page; c.stroke();
        if (n.bad || n.flags & 150) {
          c.beginPath(); c.arc(x, y, r + 4, 0, 6.2832); c.lineWidth = 1.4; c.strokeStyle = col; c.stroke();
          if (r >= 5) { c.fillStyle = '#fff'; c.font = '700 ' + Math.round(Math.min(15, r * 1.3)) + 'px system-ui'; c.textBaseline = 'middle'; c.fillText('!', x, y); c.textBaseline = 'top'; }
        }
      }
      if (i === M.hover || M.sel[n.id]) { c.beginPath(); c.arc(x, y, r + 6, 0, 6.2832); c.lineWidth = M.sel[n.id] ? 2.4 : 1.6; c.strokeStyle = M.sel[n.id] ? C.internal : C.ink; c.stroke(); }
      var main = n.other ? '+' + fCount(n.other) + ' ' + n.kind : (n.name || n.id);
      if (main.length > 28) main = '…' + main.slice(-27);
      var sub = !n.other && n.name ? n.id + (n.cc ? ' ' + flag(n.cc).trim() : '') : flag(n.cc).trim();
      c.font = (i < 12 ? '600 ' : '') + '11.5px system-ui, sans-serif';
      var tw = c.measureText(main).width, top = y + r + (n.bad || n.flags & 150 ? 7 : 3), two = sub && (i < 12 || k > 1.3 || i === M.hover);
      var rect = [x - tw / 2 - 3, top, x + tw / 2 + 3, top + (two ? 26 : 14)];
      if (i !== M.hover) for (var q = 0; q < placed.length; q++) { var o = placed[q]; if (rect[0] < o[2] && rect[2] > o[0] && rect[1] < o[3] && rect[3] > o[1]) return; }
      placed.push(rect);
      c.lineWidth = 3.2; c.strokeStyle = C.page; c.strokeText(main, x, top); c.fillStyle = C.ink; c.fillText(main, x, top);
      if (two) { c.font = '10.5px system-ui, sans-serif'; c.strokeText(sub, x, top + 13); c.fillStyle = C.ink2; c.fillText(sub, x, top + 13); }
    });
  }
  (function () {
    var cv = $('map'), drag = null;
    function at(ev) { var r = cv.getBoundingClientRect(); return [ev.clientX - r.left, ev.clientY - r.top]; }
    function pick(p) {
      var best = -1, bd = 1e9;
      M.nodes.forEach(function (n, i) {
        var d = Math.hypot(n.x * AX * M.k + M.tx - p[0], n.y * M.k + M.ty - p[1]);
        if (d <= Math.max((n.sr || n.r) + 4, 12) && d < bd) { bd = d; best = i; }
      });
      return best;
    }
    cv.addEventListener('contextmenu', function (ev) {
      var hit = pick(at(ev));
      if (hit < 0 || M.nodes[hit].other) { ev.preventDefault(); return; }
      var id = M.nodes[hit].id, ids = Object.keys(M.sel);
      if (ids.length > 1 && M.sel[id]) { openMenu(ev, ['ip:' + ids.join(','), '-ip:' + ids.join(','), 'client:' + ids.join(','), 'server:' + ids.join(',')], ids.join('\n')); return; }
      M.sel = {};
      openMenu(ev, ipTerms('ip', id).slice(2).concat(['client:' + id, 'server:' + id]), id);
    });
    cv.addEventListener('pointerdown', function (ev) { if (ev.button) return; var p = at(ev); drag = { p: p, n: pick(p), tx: M.tx, ty: M.ty, moved: false }; cv.setPointerCapture(ev.pointerId); $('tip').hidden = true; });
    cv.addEventListener('pointermove', function (ev) {
      var p = at(ev);
      if (drag) {
        if (!drag.moved && Math.hypot(p[0] - drag.p[0], p[1] - drag.p[1]) < 4) return;
        drag.moved = true; M.moved = true;
        if (drag.n >= 0) { var n = M.nodes[drag.n]; n.fixed = true; n.x = (p[0] - M.tx) / M.k / AX; n.y = (p[1] - M.ty) / M.k; heat(0.08); }
        else { M.tx = drag.tx + p[0] - drag.p[0]; M.ty = drag.ty + p[1] - drag.p[1]; drawMap(); }
        return;
      }
      var hit = pick(p);
      if (hit !== M.hover) { M.hover = hit; drawMap(); }
      cv.style.cursor = hit >= 0 ? 'pointer' : 'grab';
      if (hit >= 0) { var n2 = M.nodes[hit]; tip(ev, (n2.other ? '+' + fCount(n2.other) + ' ' + n2.kind : n2.id + (n2.name ? '  ' + n2.name : '') + (n2.cc ? '  ' + n2.cc : '')) + '\n↑ ' + fBytes(n2.tx) + '  ↓ ' + fBytes(n2.rx)); }
      else $('tip').hidden = true;
    });
    cv.addEventListener('pointerup', function (ev) {
      var d = drag; drag = null;
      if (!d) return;
      if (d.n >= 0 && d.moved) { M.nodes[d.n].fixed = false; return; }
      if (d.moved || d.n < 0 || M.nodes[d.n].other) return;
      var id = M.nodes[d.n].id;
      if (ev.metaKey || ev.ctrlKey) { if (M.sel[id]) delete M.sel[id]; else M.sel[id] = 1; drawMap(); }
      else addTerm('ip', id, ev.shiftKey || ev.altKey);
    });
    cv.addEventListener('pointerleave', function () { if (!drag) { M.hover = -1; $('tip').hidden = true; drawMap(); } });
    cv.addEventListener('wheel', function (ev) {
      ev.preventDefault();
      var p = at(ev), f = Math.exp(-ev.deltaY * (ev.deltaMode ? 0.05 : 0.0016)), k = Math.min(8, Math.max(0.15, M.k * f));
      f = k / M.k; M.tx = p[0] - (p[0] - M.tx) * f; M.ty = p[1] - (p[1] - M.ty) * f; M.k = k; M.moved = true; drawMap();
    }, { passive: false });
    $('fit').addEventListener('click', function () { M.moved = false; fit(); drawMap(); });
    $('nodes').addEventListener('change', loadGraph);
  })();
  var graphGen = 0;
  function loadGraph() {
    var g = ++graphGen;
    api('graph', { q: S.q, nodes: $('nodes').value }).then(function (d) { if (g === graphGen) mapData(d); }).catch(function () { });
  }

  var plist = new VList($('plist'), 19, function (offset, limit) { return api('packets', { flow: S.flow, offset: offset, limit: limit, q: S.q, frame: S.want >= 0 ? S.want : undefined }); }, function (r) {
    var row = el('div', 'row' + (r[0] === S.frame ? ' sel' : ''));
    [[String(r[0] + 1), 62, r[6] ? 'num mark' : 'num dim'], [(r[1] - S.flowT0).toFixed(6), 82, 'num'], [r[2] ? '→' : '←', 20, r[2] ? 'k1' : 'k2'], [String(r[3]), 46, 'num'], [r[4], 50, ''], [r[5], 700, '']].forEach(function (c) {
      var d = el('div', c[2], c[0]); d.style.width = c[1] + 'px'; row.appendChild(d);
    });
    row.addEventListener('click', function () { S.keys = 'packets'; showPacket(r[0]); });
    return row;
  });
  function evidence(r) {
    var box = $('why'), flow = r[0];
    box.textContent = ''; box.hidden = true;
    api('evidence', { stream: flow }).then(function (lines) {
      if (flow !== S.flow) return;
      lines.forEach(function (line) { box.appendChild(el('span', '', line)); });
      box.hidden = !lines.length;
    }).catch(function () { box.hidden = true; });
  }
  function selectFlow(r, frame, hit) {
    var fresh = r[0] !== S.flow;
    S.hit = hit || null;
    if (fresh || hit) S.rawTls = false;
    if (hit && S.sdir && S.sdir !== hit[12] + 1) turnSides(0);
    S.flow = r[0]; S.flowT0 = r[1]; S.frame = -1; S.want = frame === undefined ? -1 : frame;
    $('detail').hidden = false; $('split-detail').hidden = false;
    $('dtitle').textContent = r[2] ? r[2] + (r[3] ? ':' + r[3] : '') + ' → ' + r[4] + (r[5] ? ':' + r[5] : '') + '  ' + (r[8] || r[7]) : r[8];
    var box = $('dfp'); box.textContent = '';
    function chip(key, value, text, why, term) {
      if (!value) return;
      var t = el('span', 'tag', text);
      t.title = why || '';
      t.addEventListener('click', function (ev) { toggleTerm((ev.shiftKey || ev.altKey ? '-' : '') + (term || groupTerm(key, value)), true); });
      t.addEventListener('contextmenu', function (ev) { openMenu(ev, cellTerms(key, r), value, GROUPABLE[key] ? key : ''); });
      return box.appendChild(t);
    }
    var named = chip('name', r[6], r[6], fromDns(r));
    if (named) named.classList.toggle('dim', borrowed(r));
    chip('tls', tlsText(r[14]), 'tls ' + tlsText(r[14]));
    chip('end', r[44], r[44], KEY.end);
    chip('retr', r[43], 'retr ' + fCount(r[43]), KEY.retr, 'retr>0');
    chip('tun', r[31], 'in ' + r[31] + (r[33] ? '  ' + r[33] + ' → ' + r[34] : ''));
    Object.keys(FPCOL).forEach(function (k) { chip(k, r[FPCOL[k]], k + ' ' + r[FPCOL[k]]); });
    $('ptree').textContent = ''; $('phex').textContent = '';
    if (fresh) evidence(r);
    table.paint(); plist.reset(); drawTimeline();
    setView(S.view);
    window.dispatchEvent(new Event('resize'));
    keepView(false);
  }
  function closeDetail() {
    S.flow = -1; $('detail').hidden = true; $('split-detail').hidden = true;
    table.paint(); window.dispatchEvent(new Event('resize')); keepView(false);
  }
  function setView(v) {
    S.view = v;
    Array.prototype.forEach.call($('dtabs').children, function (b) { b.classList.toggle('on', b.dataset.v === v); });
    $('dbody').hidden = v !== 'packets'; $('stream').hidden = v !== 'stream'; $('items').hidden = v !== 'items';
    if (S.flow < 0) return;
    if (v === 'stream') loadStream(); else if (v === 'items') loadItems(); else plist.paint();
  }
  Array.prototype.forEach.call($('dtabs').children, function (b) { b.addEventListener('click', function () { setView(b.dataset.v); keepView(false); }); });
  function save(name, params, path, done) {
    var qs = [], asked = inView();
    params = Object.assign({ cap: asked }, params);
    for (var k in params) if (params[k] !== undefined) qs.push(k + '=' + encodeURIComponent(params[k]));
    fetch('/api/' + (path || 'item') + '?' + qs.join('&'), { headers: { 'X-Trawl': token } }).then(function (r) {
      if (r.status === 409) { replaced(asked); return; }
      if (!r.ok) return r.json().then(function (j) { throw new Error(j.error || r.status); }, function () { throw new Error(r.status); });
      var given = /filename="([^"]+)"/.exec(r.headers.get('Content-Disposition') || '');
      return r.blob().then(function (blob) {
        var a = el('a'), url = URL.createObjectURL(blob);
        a.href = url; a.download = name || (given ? given[1] : 'item'); document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
      });
    }).catch(function (e) { $('err').textContent = 'save: ' + e.message; }).then(function () { if (done) done(); });
  }
  function loadItems() {
    var box = $('items'), flow = S.flow;
    box.textContent = '';
    box.appendChild(el('div', 'empty', '…'));
    api('items', { flow: flow }).then(function (res) {
      if (flow !== S.flow || S.view !== 'items') return;
      box.textContent = '';
      if (!res.items.length) { box.appendChild(el('div', 'empty', 'nothing recognised in ' + fBytes(res.bytes))); return; }
      res.items.forEach(function (it, n) {
        var row = el('div', 'it ' + it.kind), det = null;
        row.appendChild(el('span', 'k', it.kind)); row.appendChild(el('span', 't', it.text)); row.appendChild(el('span', 'i', it.info));
        if (it.save) {
          var b = el('button', '', 'save' + (it.size ? ' ' + fBytes(it.size) : ''));
          b.addEventListener('click', function (ev) { ev.stopPropagation(); save(it.name, { flow: flow, n: n }); });
          row.appendChild(b);
        }
        row.addEventListener('click', function () {
          if (det) { det.remove(); det = null; return; }
          if (!it.fields.length) return;
          det = el('div', 'fields');
          it.fields.forEach(function (f) { var line = el('div'); line.appendChild(el('b', '', f[0])); line.appendChild(el('span', '', f[1])); det.appendChild(line); });
          row.parentNode.insertBefore(det, row.nextSibling);
        });
        row.addEventListener('contextmenu', function (ev) {
          var all = it.kind + '  ' + it.text + (it.info ? '  ' + it.info : '') + it.fields.map(function (f) { return '\n' + f[0] + ': ' + f[1]; }).join('');
          openMenu(ev, [{ label: 'copy all fields', run: function () { if (navigator.clipboard) navigator.clipboard.writeText(all); } }], it.text, '', true);
        });
        box.appendChild(row);
      });
    }).catch(function (e) { box.textContent = ''; box.appendChild(el('div', 'empty', e.message)); });
  }
  plist.onTotal = function (res) {
    if (S.frame >= 0 || !res.rows.length) return;
    var at = res.at !== undefined ? res.at : res.first;
    S.want = -1;
    if (at === undefined || at >= res.total) { showPacket(res.rows[0][0]); return; }
    plist.fetch(Math.floor(at / VList.PAGE)).then(function () { var r = plist.at(at); if (r && S.frame < 0) { showPacket(r[0]); plist.show(Math.min(res.total - 1, at + 3)); plist.show(at); } });
  };
  function showPacket(n) {
    S.frame = n; plist.paint();
    api('packet', { n: n, q: S.q }).then(function (p) {
      if (p.frame !== S.frame) return;
      var hex = $('phex'), tree = $('ptree'), bytes = p.hex.length / 2, cells = [], asc = [], shown = Math.min(bytes, 8192);
      hex.textContent = '';
      for (var o = 0; o < shown; o += 16) {
        hex.appendChild(el('i', '', ('000' + o.toString(16)).slice(-4) + '  '));
        var tail = document.createDocumentFragment();
        for (var i = o; i < o + 16; i++) {
          if (i < shown) {
            var v = parseInt(p.hex.substr(i * 2, 2), 16), hb = el('b', '', p.hex.substr(i * 2, 2)), ab = el('b', '', v >= 32 && v < 127 ? String.fromCharCode(v) : '.');
            cells.push(hb); asc.push(ab); hex.appendChild(hb); tail.appendChild(ab);
          } else hex.appendChild(document.createTextNode('  '));
          hex.appendChild(document.createTextNode(i % 16 === 7 ? '  ' : ' '));
        }
        hex.appendChild(document.createTextNode(' ')); hex.appendChild(tail); hex.appendChild(document.createTextNode('\n'));
      }
      if (shown < bytes) hex.appendChild(el('i', '', '… ' + (bytes - shown) + ' more bytes'));
      (p.hits || []).forEach(function (h) { for (var i = h[0]; i < Math.min(h[0] + h[1], shown); i++) { cells[i].classList.add('hit'); asc[i].classList.add('hit'); } });
      if (p.hits && p.hits.length && cells[p.hits[0][0]]) cells[p.hits[0][0]].scrollIntoView({ block: 'nearest' });
      hex.oncontextmenu = function (ev) {
        var sel = window.getSelection(), on = sel.rangeCount && !sel.isCollapsed, lo = -1, hi = -1;
        for (var i = 0; i < shown; i++) if (on ? sel.containsNode(cells[i], true) || sel.containsNode(asc[i], true) : cells[i] === ev.target || asc[i] === ev.target) { if (lo < 0) lo = i; hi = i; }
        if (lo < 0) return;
        var hx = p.hex.substr(lo * 2, (Math.min(hi, lo + 63) - lo + 1) * 2);
        openMenu(ev, ['hex:' + hx, '-hex:' + hx], hx.replace(/(..)/g, '$1 ').trim());
      };
      var lit = [], onNode = null;
      function light(off, len, node) {
        lit.forEach(function (b) { b.classList.remove('hl'); }); lit = [];
        if (onNode) onNode.classList.remove('on');
        onNode = node; if (node) node.classList.add('on');
        for (var i = off; i < Math.min(off + len, shown); i++) { cells[i].classList.add('hl'); asc[i].classList.add('hl'); lit.push(cells[i], asc[i]); }
        if (lit.length) lit[0].scrollIntoView({ block: 'nearest' });
      }
      function build(nodes, depth) {
        var frag = document.createDocumentFragment();
        nodes.forEach(function (nd) {
          var line = el('span', 'f'); line.appendChild(el('span', '', nd[0])); if (nd[1] !== '') line.appendChild(el('span', 'v', nd[1]));
          line.addEventListener('click', function (ev) { light(nd[2], nd[3], line); if (nd[4].length) ev.stopPropagation(); });
          line.addEventListener('mouseenter', function () { if (!onNode || !onNode.dataset.pin) light(nd[2], nd[3], line); });
          line.addEventListener('contextmenu', function (ev) {
            var hx = p.hex.substr(nd[2] * 2, Math.min(nd[3], 64) * 2), own = nd[5] || [], fp = nd[0].toLowerCase();
            ev.stopPropagation();
            if (!own.length && FPCOL[fp] !== undefined && nd[1] !== '') { openMenu(ev, [fp + ':' + nd[1], '-' + fp + ':' + nd[1]], nd[1]); return; }
            openMenu(ev, own.concat(hx && !(own.length && nd[4].length) ? ['hex:' + hx, '-hex:' + hx] : []), nd[1] !== '' ? nd[1] : nd[0]);
          });
          if (nd[4].length) {
            var det = el('details'), sum = el('summary'); sum.appendChild(line); det.appendChild(sum); det.open = depth === 0 ? false : false;
            det.appendChild(build(nd[4], depth + 1)); frag.appendChild(det);
          } else { var leaf = el('div', 'leaf'); leaf.appendChild(line); frag.appendChild(leaf); }
        });
        return frag;
      }
      tree.textContent = '';
      tree.appendChild(el('div', 'leaf dim', '#' + (p.frame + 1) + '  ' + fExact(p) + '  ' + p.wire + ' B' + (p.captured < p.wire ? ' (' + p.captured + ' captured)' : '') + '  ' + p.linktype));
      tree.appendChild(build(p.tree, 0));
      var last = tree.querySelectorAll(':scope > details'); if (last.length) last[last.length - 1].open = true;
    });
  }
  var streamGen = 0;
  function streamHolds(chunks, hit) {
    var p = 2 * hit[4], n = 2 * hit[8].length, got = '', i, v, text = '';
    chunks.forEach(function (ch) {
      if (ch[0] !== !hit[12]) return;
      if (got.length < n && p < ch[1].length) { got += ch[1].substr(p, n - got.length); p = 0; } else p = Math.max(0, p - ch[1].length);
    });
    for (i = 0; i < got.length; i += 2) { v = parseInt(got.substr(i, 2), 16); text += v >= 32 && v < 127 ? String.fromCharCode(v) : '.'; }
    return text === hit[8];
  }
  function turnSides(to) { S.sdir = to; $('sdir').textContent = ['\u21c4', '\u2192', '\u2190'][to]; }
  function loadStream() {
    var body = $('sbody'), g = ++streamGen; body.textContent = '';
    api('stream', { flow: S.flow, raw: S.rawTls ? 1 : undefined }).then(function (st) {
      if (g !== streamGen) return;
      body.textContent = '';
      var tls = st.tls, open = tls && tls.ok;
      $('sraw').hidden = !(open || (tls && tls.raw)); $('sraw').textContent = S.rawTls ? 'decrypted' : 'raw';
      $('sinfo').textContent = fBytes(st.bytes) + (st.cut ? ' …' : '') + (st.lost ? '   ' + fBytes(st.lost) + ' missing' : '') +
        (open ? '   decrypted ' + tls.version + (tls.why ? ', ' + tls.why : '') : tls && tls.why ? '   not decrypted: ' + tls.why : '');
      var sent = [0, 0], hit = open && S.hit && S.hit[10] === S.flow ? S.hit : null, marks = [];
      function mark(box, text) { marks.push(box.appendChild(el('b', 'hit', text))); }
      function streamText(h, at) {
        var text = '', i, v;
        if (S.hexMode) {
          for (i = 0; i < h.length; i += 32) {
            var line = h.substr(i, 32), a = '';
            for (var j = 0; j < line.length; j += 2) { v = parseInt(line.substr(j, 2), 16); a += v >= 32 && v < 127 ? String.fromCharCode(v) : '.'; }
            text += ('00000' + (at + i / 2).toString(16)).slice(-6) + '  ' + line.replace(/(..)/g, '$1 ') + ' '.repeat((32 - line.length) / 2 * 3) + ' ' + a + '\n';
          }
        } else {
          for (i = 0; i < h.length; i += 2) { v = parseInt(h.substr(i, 2), 16); text += v === 10 || v === 9 || (v >= 32 && v < 127) ? String.fromCharCode(v) : v === 13 ? '' : '.'; }
        }
        return text;
      }
      if (hit && !streamHolds(st.chunks, hit)) hit = null;
      st.chunks.forEach(function (ch) {
        var side = ch[0] ? 0 : 1, h = ch[1], from = sent[side], size = h.length / 2;
        sent[side] += size;
        if (S.sdir && S.sdir !== side + 1) return;
        var box = el('div', ch[0] ? 'up' : 'down'), a = 0, b = 0;
        if (hit && hit[12] === side) {
          a = Math.max(0, Math.min(size, hit[4] - from)); b = Math.max(a, Math.min(size, hit[4] + hit[5] - from));
          if (S.hexMode && b > a) { a -= a % 16; b = Math.min(size, Math.ceil(b / 16) * 16); }
        }
        box.appendChild(document.createTextNode(streamText(h.slice(0, 2 * a), 0)));
        if (b > a) mark(box, streamText(h.slice(2 * a, 2 * b), a));
        box.appendChild(document.createTextNode(streamText(h.slice(2 * b), b)));
        body.appendChild(box);
      });
      if (open && S.hit && S.hit[10] === S.flow && !hit) {
        var far = body.appendChild(el('div', S.hit[12] ? 'down' : 'up', '… at ' + S.hit[4] + '  ' + S.hit[7]));
        mark(far, S.hit[8]); far.appendChild(document.createTextNode(S.hit[9]));
      }
      if (marks.length) marks[0].scrollIntoView({ block: 'center' });
    });
  }
  $('sbody').addEventListener('contextmenu', function (ev) {
    var t = String(window.getSelection()).split('\n')[0].slice(0, 120);
    if (!t.trim()) return;
    var term = 'find:"' + t.replace(/[\\"]/g, '\\$&') + '"';
    openMenu(ev, [term, '-' + term], t);
  });
  $('shex').addEventListener('click', function () { S.hexMode = !S.hexMode; $('shex').textContent = S.hexMode ? 'text' : 'hex'; loadStream(); });
  $('sdir').addEventListener('click', function () { turnSides(((S.sdir || 0) + 1) % 3); loadStream(); });
  $('sraw').addEventListener('click', function () { S.rawTls = !S.rawTls; loadStream(); });
  $('ssave').addEventListener('click', function (ev) {
    ev.stopPropagation();
    var raw = S.rawTls ? 1 : undefined;
    openMenu(ev, [{ label: 'client bytes', run: function () { save('', { flow: S.flow, side: 0, raw: raw }, 'raw'); } },
      { label: 'server bytes', run: function () { save('', { flow: S.flow, side: 1, raw: raw }, 'raw'); } }], '', '', true);
  });
  $('dclose').addEventListener('click', closeDetail);

  function tip(ev, text) {
    var t = $('tip'); t.textContent = text; t.hidden = false;
    var r = t.getBoundingClientRect();
    t.style.left = Math.min(window.innerWidth - r.width - 6, ev.clientX + 14) + 'px';
    t.style.top = Math.min(window.innerHeight - r.height - 6, ev.clientY + 14) + 'px';
  }
  function splitter(bar, target, horizontal, key) {
    try { if (localStorage.getItem(key)) target.style.flexBasis = localStorage.getItem(key); } catch (e) { }
    function keep() { try { localStorage.setItem(key, target.style.flexBasis); } catch (e) { } window.dispatchEvent(new Event('resize')); }
    bar.addEventListener('dblclick', function () {
      if (horizontal) return;
      target.style.flexBasis = target.getBoundingClientRect().width < window.innerWidth * 0.45 ? '55%' : '26%'; keep();
    });
    bar.addEventListener('pointerdown', function (ev) {
      bar.setPointerCapture(ev.pointerId);
      function move(e) {
        if (horizontal) target.style.flexBasis = Math.max(90, Math.min(window.innerHeight - 220, window.innerHeight - e.clientY)) + 'px';
        else target.style.flexBasis = Math.max(120, Math.min(window.innerWidth - 240, e.clientX)) + 'px';
        window.dispatchEvent(new Event('resize'));
      }
      function up() { bar.removeEventListener('pointermove', move); bar.removeEventListener('pointerup', up); keep(); }
      bar.addEventListener('pointermove', move); bar.addEventListener('pointerup', up);
    });
  }
  splitter($('split-map'), $('mapbox'), false, 'trawl-map');
  splitter($('split-detail'), $('detail'), true, 'trawl-detail');
  window.addEventListener('resize', function () { drawTimeline(); if (!M.moved) fit(); drawMap(); });
  (function () {
    var order = ['auto', 'dark', 'light'], cur = 'auto';
    try { cur = localStorage.getItem('trawl-theme') || 'auto'; } catch (e) { }
    function apply() {
      if (cur === 'auto') document.documentElement.removeAttribute('data-theme'); else document.documentElement.setAttribute('data-theme', cur);
      $('theme').textContent = cur; drawTimeline(); drawMap();
    }
    $('theme').addEventListener('click', function () { cur = order[(order.indexOf(cur) + 1) % 3]; try { localStorage.setItem('trawl-theme', cur); } catch (e) { } apply(); });
    apply();
  })();

  var refreshGen = 0;
  function refresh() {
    $('err').textContent = ''; $('fbox').classList.remove('bad'); clearSel(); stopping = false;
    $('noise').classList.toggle('on', hasTerm('-is:noise'));
    $('more').classList.toggle('on', MORE.some(function (name) { return hasTerm('is:' + name); }));
    if (S.back && !S.back.terms.every(hasTerm)) S.back = null;
    showBack();
    S.wideGo = false;
    Array.prototype.forEach.call($('lenses').children, function (b) { b.classList.toggle('on', hasTerm('is:' + b.dataset.l)); });
    table.reset(); rest();
  }
  function rest() {
    loadGraph();
    var g = ++refreshGen;
    api('timeline', { q: S.q, bins: Math.max(60, Math.min(1200, Math.floor($('tl').clientWidth / 2))) }).then(function (d) { if (g === refreshGen) { TL.data = d; drawTimeline(); } }).catch(function () { });
    api('totals', { q: S.q }).then(function (t) { if (g === refreshGen) $('hits').textContent = many(t.flows, 'stream') + '  ' + many(t.packets, 'pkt') + '  ' + fBytes(t.bytes); }).catch(function () { if (g === refreshGen) $('hits').textContent = ''; });
  }
  var PAST = [], pastAt = -1, restoring = false, viewTimer = 0;
  try { PAST = JSON.parse(kept('trawl-filters')) || []; } catch (e) { PAST = []; }
  function remember() {
    if (!S.q || PAST[PAST.length - 1] === S.q) return;
    PAST = PAST.filter(function (q) { return q !== S.q; }).concat(S.q).slice(-50);
    keep('trawl-filters', JSON.stringify(PAST));
  }
  function recall(d) {
    var at = (pastAt < 0 ? PAST.length : pastAt) + d;
    if (PAST[at] === S.q) at += d;
    if (at < 0) return;
    pastAt = at < PAST.length ? at : -1;
    $('q').value = pastAt < 0 ? '' : PAST[pastAt];
  }
  function enc(v) { return encodeURIComponent(v).replace(/%(3A|2F|2C)/g, decodeURIComponent); }
  function viewState() {
    var h = home(), out = [], off = [];
    function put(key, value) { if (value !== '') out.push(key + '=' + enc(String(value))); }
    S.terms.forEach(function (x, i) { if (!x.on) off.push(i); });
    put('q', S.terms.map(function (x) { return x.t; }).join(' '));
    put('off', off.join(','));
    put('list', S.group);
    if (S.sort !== h.sort || S.desc !== h.desc) put('sort', (S.desc ? '-' : '') + S.sort);
    if (S.cap) put('cap', 1);
    if (S.flow >= 0) put('s', S.flow);
    if (S.flow >= 0 && S.view !== 'packets') put('v', S.view);
    return out.join('&');
  }
  function writeView(push) {
    var to = address(viewState());
    if (restoring || !S.summary || to === location.pathname + location.search + location.hash) return;
    history[push ? 'pushState' : 'replaceState']({ loads: S.loads }, '', to);
  }
  function keepView(push) {
    clearTimeout(viewTimer);
    if (push) writeView(true); else viewTimer = setTimeout(writeView, 250, false);
  }
  function showView(v) {
    var off = (v.off || '').split(','), order = /^(-?)(.+)$/.exec(v.sort || '');
    clearTimeout(viewTimer); restoring = true;
    setList(listed(v.list) ? v.list : '');
    if (order && shown().some(function (c) { return c.sort === order[2]; })) { S.sort = order[2]; S.desc = !!order[1]; }
    S.terms = split(v.q || '').map(function (t, i) { return { t: t, on: off.indexOf(String(i)) < 0 }; });
    drawHead(); apply();
    restoring = false;
    var tab = v.v === 'stream' || v.v === 'items' ? v.v : 'packets';
    if (v.s === undefined || (history.state && history.state.loads !== S.loads)) closeDetail();
    else if (Number(v.s) !== S.flow) { S.view = tab; api('flow', { id: v.s }).then(function (res) { S.keys = 'flows'; selectFlow(res.row); }, closeDetail); }
    else if (tab !== S.view) setView(tab);
  }
  window.addEventListener('popstate', function () {
    var v = addressState(), cap = v.cap ? 1 : 0;
    if (takeToken() && !S.summary) { learn().then(poll); return; }
    if (!S.summary) return;
    if (cap === (S.cap || 0)) { showView(v); return; }
    S.cap = cap;
    api('status').then(function (now) { header(now); S.flow = -1; M.pos = {}; M.moved = false; showView(v); });
  });
  function type(text) {
    var q = $('q'), had = q.value.trim();
    q.value = (had ? had + ' ' : '') + text; q.focus();
  }
  function drawHelp() {
    var cols = el('div');
    function part(title, list, pick) {
      cols.appendChild(el('h4', '', title));
      list.forEach(function (e) {
        var b = el('button');
        b.appendChild(el('b', '', e[0])); b.appendChild(el('span', '', e[1]));
        b.addEventListener('click', function () { hideHelp(); pick(e[0]); });
        cols.appendChild(b);
      });
    }
    part('keys', HELP.keys, function (key) { type(key + ':'); });
    part('flags', HELP.flags, function (name) { type('is:' + name); });
    part('group by', HELP.groups.filter(function (g) { return listed(g[0]); }), groupBy);
    $('help').appendChild(cols);
  }
  function showHelp() {
    var box = $('help'), top = $('fbox').getBoundingClientRect().bottom + 4;
    if (!HELP) { learn().then(function () { if (HELP) showHelp(); }); return; }
    if (!box.firstChild) drawHelp();
    closeMenu();
    box.style.top = top + 'px'; box.style.maxHeight = (window.innerHeight - top - 10) + 'px';
    box.hidden = false;
  }
  function hideHelp() {
    var box = $('help');
    if (box.contains(document.activeElement)) $('q').focus();
    box.hidden = true;
  }
  function toggleHelp() { if ($('help').hidden) showHelp(); else hideHelp(); }
  document.addEventListener('click', function (ev) { if (!$('help').contains(ev.target)) hideHelp(); });
  $('q').addEventListener('keydown', function (ev) {
    var q = $('q');
    if (ev.key === '?' && !q.value) { ev.preventDefault(); toggleHelp(); }
    else if (ev.key === 'Escape' && searching()) { ev.stopPropagation(); stopSearch(); }
    else if (ev.key === 'Enter' && q.value.trim()) {
      var typed = split(q.value);
      hideHelp();
      if (pastAt >= 0) S.terms = [];
      q.value = ''; pastAt = -1; typed.forEach(function (t) { S.terms.push({ t: t, on: true }); }); apply();
    }
    else if (ev.key === 'Backspace' && !q.value && S.terms.length) { ev.preventDefault(); q.value = S.terms.pop().t; apply(); }
    else if ((ev.key === 'ArrowUp' || ev.key === 'ArrowDown') && $('help').hidden && (!q.value || q.value === PAST[pastAt])) { ev.preventDefault(); recall(ev.key === 'ArrowUp' ? -1 : 1); }
  });
  $('q').addEventListener('input', function () { if (!$('q').value) pastAt = -1; });
  $('fbox').addEventListener('click', function (ev) { if (ev.target === $('fbox')) $('q').focus(); });
  $('clear').addEventListener('click', function () { $('q').value = ''; setQ(''); $('q').focus(); });
  $('noise').addEventListener('click', function () { toggleTerm('-is:noise'); });
  $('more').addEventListener('click', function (ev) {
    ev.stopPropagation();
    ctx.textContent = '';
    MORE.forEach(function (name) {
      var n = S.summary ? S.summary.lenses[name] || 0 : 0, b = el('button', n ? '' : 'dim', (hasTerm('is:' + name) ? '✓ ' : '') + name);
      b.title = WHY[name] || '';
      b.appendChild(el('small', '', fCount(n)));
      b.addEventListener('click', function () { toggleTerm('is:' + name); });
      ctx.appendChild(b);
    });
    var help = el('button', '', 'help');
    help.appendChild(el('small', '', '?'));
    help.addEventListener('click', function (ev) { ev.stopPropagation(); showHelp(); });
    ctx.appendChild(el('hr')); ctx.appendChild(help);
    ctx.hidden = false;
    var r = $('more').getBoundingClientRect(), w = ctx.getBoundingClientRect().width;
    ctx.style.left = Math.max(4, Math.min(r.left, window.innerWidth - w - 6)) + 'px'; ctx.style.top = (r.bottom + 4) + 'px';
  });
  function dismiss() { $('overlay').hidden = true; S.slot = 0; }
  function closeTop() {
    if (!ctx.hidden || !$('colmenu').hidden) { $('colmenu').hidden = true; closeMenu(); }
    else if (!$('help').hidden) hideHelp();
    else if (searching() && $('detail').hidden) stopSearch();
    else if (Object.keys(SEL).length || Object.keys(M.sel).length) { clearSel(); M.sel = {}; table.paint(); drawMap(); }
    else if (!$('overlay').hidden) { if (S.summary && $('progress').hidden) dismiss(); }
    else if (!$('detail').hidden) closeDetail();
  }
  document.addEventListener('keydown', function (ev) {
    var at = document.activeElement, tag = at.tagName, d = ev.key === 'ArrowDown' ? 1 : ev.key === 'ArrowUp' ? -1 : 0;
    if (ev.key === '/' && tag !== 'INPUT') { ev.preventDefault(); $('q').focus(); $('q').select(); }
    var menu = !ctx.hidden ? ctx : !$('help').hidden ? $('help') : null;
    if ((ev.key === 'F1' || (ev.key === '?' && tag !== 'INPUT')) && $('overlay').hidden) { ev.preventDefault(); toggleHelp(); return; }
    if (ev.key === 'Escape') closeTop();
    if (menu) { if (d) { ev.preventDefault(); menuStep(d, menu); } return; }
    if (/INPUT|SELECT/.test(tag) || !$('overlay').hidden) return;
    if (d && S.keys === 'packets' && S.view === 'packets' && !$('detail').hidden) { plist.step(function (x) { return x[0] === S.frame; }, d, function (r) { showPacket(r[0]); }); ev.preventDefault(); }
    else if (d && (at === $('gbody') || ((at === document.body || tag === 'BUTTON') && (S.keys === 'flows' || $('detail').hidden)))) { $('gbody').focus(); moveCursor(d); ev.preventDefault(); }
    if (at !== $('gbody')) return;
    if (ev.key === 'Enter' && table.at(table.cur)) openRow(table.at(table.cur), table.cur);
    else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowRight') { ev.preventDefault(); moveCell(ev.key === 'ArrowLeft' ? -1 : 1); }
    else if (ev.key === 'ContextMenu' || (ev.shiftKey && ev.key === 'F10')) { ev.preventDefault(); cellMenu(); }
  });

  function base(path) { return path.split(/[\\/]/).pop(); }
  function header(st) {
    if (!st.other) S.cap = 0;
    var sum = S.cap ? st.other : st.summary, box = $('file');
    S.summary = sum;
    if (S.days !== (fDay(sum.first) !== fDay(sum.last))) { S.days = !S.days; drawHead(); }
    document.title = base(sum.file) + ' – trawl';
    box.textContent = ''; box.title = sum.file;
    [st.summary, st.other].forEach(function (c, i) {
      if (!c) return;
      if (i) box.appendChild(document.createTextNode('  ⇄  '));
      var name = el('span', 'cap' + (i === (S.cap || 0) ? ' on' : ''), base(c.file));
      name.addEventListener('click', function () { if (i !== (S.cap || 0)) { S.cap = i; api('status').then(function (now) { header(now); S.flow = -1; $('detail').hidden = true; $('split-detail').hidden = true; M.pos = {}; M.moved = false; apply(); }); } });
      box.appendChild(name);
      if (i) { var x = el('span', 'x', '\u00d7'); x.title = 'close'; x.addEventListener('click', function () { S.cap = 0; api('close', {}, true).then(poll); }); box.appendChild(x); }
    });
    SCOLS[2].t = base(st.summary.file).slice(0, 10); SCOLS[3].t = st.other ? base(st.other.file).slice(0, 10) : 'B';
    $('counts').textContent = many(sum.packets, 'pkt') + '  ' + fBytes(sum.bytes) + '  ' + many(sum.flows, 'stream') + '  ' + many(sum.hosts, 'host') + (sum.packets ? '  ' + fDate(sum.first) + ' ' + fZone(sum.first) : '') + (sum.last - sum.first < 0.0005 ? '' : '  ' + fDur(sum.last - sum.first)) + (sum.keys ? '  ' + many(sum.keys, 'tls key') : '') + '  ' + sum.engine + (sum.warnings.length ? '  ⚠ ' + sum.warnings.join('; ') : '');
    var box = $('lenses'); box.textContent = '';
    CHIPS.forEach(function (l) {
      if (!sum.lenses[l[0]]) return;
      var b = el('button', 'chip', l[1]); b.dataset.l = l[0]; b.title = WHY[l[0]] || ''; b.appendChild(el('small', '', fCount(sum.lenses[l[0]])));
      b.addEventListener('click', function () { toggleTerm('is:' + l[0]); });
      box.appendChild(b);
    });
    $('noise').textContent = 'noise'; $('noise').appendChild(el('small', '', fCount(sum.lenses.noise)));
    COLS.forEach(function (c) { if (c.k === 'tun' && !PICKED.tun) { c.off = !sum.lenses.tunnel; if (c.box) c.box.checked = !c.off; } });
  }
  function ready(st) {
    var first = !S.summary, v = first ? addressState() : special() ? {} : { list: S.group, sort: (S.desc ? '-' : '') + S.sort };
    if (v.cap) S.cap = 1;
    header(st);
    S.flow = -1;
    M.pos = {}; M.nodes = []; M.edges = []; M.moved = false;
    $('overlay').hidden = true;
    showView(v); keepView(!first);
  }
  function poll() {
    api('status').then(function (st) {
      if (st.state === 'loading') {
        var p = st.progress || {};
        $('overlay').hidden = false; $('progress').hidden = false; $('picker').hidden = true;
        $('pstage').textContent = { read: 'reading', unpack: 'decompressing', index: 'indexing' }[p.stage] || '';
        $('pbar').firstChild.style.width = (p.total ? Math.min(100, 100 * p.done / p.total) : 0) + '%';
        $('pnum').textContent = (p.total ? fBytes(p.done) + ' / ' + fBytes(p.total) : '') + (p.packets ? '   ' + fCount(p.packets) + ' pkts' : '');
        setTimeout(poll, 200);
      } else if (st.state === 'ready' && st.summary && (!S.summary || st.loads !== S.loads || S.stale)) {
        var second = S.slot === 1 && st.other, stale = S.stale;
        S.loads = st.loads; S.slot = 0; S.stale = false;
        if (second && S.summary) { header(st); $('overlay').hidden = true; $('group').value = 'shared'; $('group').dispatchEvent(new Event('change')); }
        else ready(st);
        if (stale) $('err').textContent = 'capture changed';
        if (S.more && S.more.length) { var rest = S.more; S.more = null; send(rest, 1); }
      } else if (st.state !== 'ready' || !S.summary || st.error) pick(st, st.error);
      else $('overlay').hidden = true;
    }).catch(function (e) {
      if (e.message !== 'forbidden') { setTimeout(poll, 1000); return; }
      $('overlay').hidden = false; $('progress').hidden = true; $('picker').hidden = false;
      $('path').hidden = true; $('lserr').textContent = 'open the link trawl printed';
    });
  }
  function pick(st, error) {
    $('overlay').hidden = false; $('progress').hidden = true; $('picker').hidden = false;
    $('lserr').textContent = error || (S.slot ? 'the capture to compare with' : '');
    $('lserr').className = error ? '' : 'note';
    $('path').focus();
    list(st && st.root ? st.root : $('path').value);
  }
  function forget() { if ($('lserr').className !== 'note') $('lserr').textContent = ''; }
  function browse(dir) { forget(); list(dir); }
  function list(dir) {
    api('ls', { dir: dir }).then(function (res) {
      $('path').value = res.dir;
      var box = $('ls'); box.textContent = '';
      if (res.error) $('lserr').textContent = res.error;
      var up = el('div', 'd'); up.appendChild(el('span', '', '..')); up.addEventListener('click', function () { browse(res.parent); }); box.appendChild(up);
      res.entries.forEach(function (e) {
        var row = el('div', e.dir ? 'd' : ''); row.appendChild(el('span', '', e.name + (e.dir ? '/' : '')));
        if (!e.dir) row.appendChild(el('small', '', fBytes(e.size)));
        var full = res.dir.replace(/[\\/]$/, '') + '/' + e.name;
        row.addEventListener('click', function () { if (e.dir) browse(full); else openFile(full); });
        box.appendChild(row);
      });
    });
  }
  function openFile(path) { forget(); api('open', { path: path, slot: S.slot || 0 }, true).then(function (res) { if (res.keys === undefined) setTimeout(poll, 100); else gotKeys(); }); }
  function gotKeys() {
    api('status').then(function (st) {
      if (!st.summary) { pick(st, ''); $('lserr').textContent = 'keys loaded, now the capture'; $('lserr').className = 'note'; return; }
      $('overlay').hidden = true; header(st);
      if (S.flow >= 0) setView(S.view);
      if (S.q) refresh();
    });
  }
  $('path').addEventListener('keydown', function (ev) {
    if (ev.key !== 'Enter') return;
    var v = $('path').value.trim();
    if (/\.(pcap|pcapng|cap|dmp)\d*(\.|$)|\.(gz|bz2|xz|zst)$/i.test(v)) openFile(v); else browse(v);
  });
  $('open').addEventListener('click', function () { S.slot = 0; api('status').then(function (st) { pick(st, ''); }); });
  $('overlay').addEventListener('click', function (ev) { if (ev.target === $('overlay') && S.summary && $('progress').hidden) dismiss(); });
  $('pcancel').addEventListener('click', function () {
    if (!sending) { api('cancel', {}, true); return; }
    var x = sending;
    sending = null;
    if (x.started) x.abort(); else api('status').then(function (st) { if (S.summary) $('overlay').hidden = true; else pick(st, ''); });
  });

  var sending = null;
  function hasFiles(ev) { var t = ev.dataTransfer && ev.dataTransfer.types; return !!t && Array.prototype.indexOf.call(t, 'Files') >= 0; }
  function send(list, slot) {
    var file = list[0];
    if (!file) return;
    $('overlay').hidden = false; $('progress').hidden = false; $('picker').hidden = true;
    $('pstage').textContent = 'copying ' + file.name; $('pbar').firstChild.style.width = '0%'; $('pnum').textContent = fBytes(file.size);
    function failed(msg) { api('status').then(function (st) { if (S.summary) { $('overlay').hidden = true; $('err').textContent = msg; } else pick(st, msg); }); }
    var x = sending = new XMLHttpRequest();
    x.open('POST', '/api/upload?name=' + encodeURIComponent(file.name) + (slot ? '&slot=1' : ''));
    x.setRequestHeader('X-Trawl', token);
    x.upload.onprogress = function (e) {
      if (!e.lengthComputable) return;
      $('pbar').firstChild.style.width = 100 * e.loaded / e.total + '%'; $('pnum').textContent = fBytes(e.loaded) + ' / ' + fBytes(e.total);
    };
    x.onloadend = function () {
      sending = null;
      var msg = '';
      if (x.status !== 200) {
        try { msg = JSON.parse(x.responseText).error; } catch (e) { msg = ''; }
        msg = msg || (x.status ? 'could not copy the file' : 'copy stopped');
      }
      var keys;
      try { keys = JSON.parse(x.responseText).keys; } catch (e) { keys = undefined; }
      if (!msg && keys !== undefined) { gotKeys(); if (list.length > 1) send(Array.prototype.slice.call(list, 1), slot); return; }
      if (!msg) { S.slot = slot; S.more = Array.prototype.slice.call(list, 1, 2); poll(); return; }
      failed(msg);
    };
    api('room', { size: file.size }).then(function () { if (sending === x) { x.started = true; x.send(file); } }, function (e) { sending = null; failed(e.message); });
  }
  window.addEventListener('dragover', function (ev) {
    if (!hasFiles(ev)) return;
    ev.preventDefault(); ev.dataTransfer.dropEffect = 'copy'; document.body.classList.add('drop');
  });
  window.addEventListener('dragleave', function (ev) { if (!ev.relatedTarget) document.body.classList.remove('drop'); });
  window.addEventListener('drop', function (ev) {
    if (!hasFiles(ev)) return;
    ev.preventDefault(); document.body.classList.remove('drop');
    if (sending || !token) return;
    var second = !!S.summary && (S.group === 'shared' || (S.slot === 1 && !$('overlay').hidden && !$('picker').hidden));
    send(ev.dataTransfer.files, second ? 1 : 0);
  });
  learn().then(poll);
})();
