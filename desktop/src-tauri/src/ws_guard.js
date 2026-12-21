(function neoGuard() {
  "use strict";
  // NEO: a tab may not open a WebSocket to this computer or the local network (the request filter does not see WebSockets).
  // An address written as an IP or a local name is judged here; a public name is asked to NEO, which resolves it as the request
  // filter does (CHECK below: NEO's own filter answers it, nothing leaves the computer). Workers get this same guard first.
  const CHECK = "https://neo-guard.invalid/ws?host=";
  const SOURCE = "(" + neoGuard.toString() + ")();";
  const v4 = (h) => {
    const p = h.split(".");
    if (p.length !== 4 || !p.every((x) => /^\d{1,3}$/.test(x) && +x < 256)) return null;
    return p.map(Number);
  };
  const v4private = (a) => a[0] === 0 || a[0] === 10 || a[0] === 127 || a[0] >= 224 ||
    (a[0] === 169 && a[1] === 254) || (a[0] === 172 && a[1] >= 16 && a[1] < 32) ||
    (a[0] === 192 && a[1] === 168) || (a[0] === 100 && a[1] >= 64 && a[1] < 128) ||
    (a[0] === 192 && a[1] === 0 && a[2] === 0) || (a[0] === 198 && (a[1] === 18 || a[1] === 19));
  const local = (raw) => {
    let h = String(raw).toLowerCase().replace(/\.$/, "");
    if (h.startsWith("[")) {
      h = h.slice(1, -1);
      const m = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/) || h.match(/^::(\d+\.\d+\.\d+\.\d+)$/);
      if (m) return v4private(v4(m[1]) || [0]);
      if (/^::ffff:[0-9a-f]{1,4}:[0-9a-f]{1,4}$/.test(h)) return true;
      return h === "::" || h === "::1" || /^(fc|fd|fe[89ab]|fe[c-f]|ff|64:ff9b:|2002:|2001:0?:|2001:db8)/.test(h) || h.startsWith("::");
    }
    const a = v4(h);
    if (a) return v4private(a);
    if (/^[\d.x]+$/.test(h)) return true; // old IPv4 spellings (0x7f.1, 2130706433): never a real public name
    return !h.includes(".") || h === "localhost" || /\.(localhost|local|internal|lan|home\.arpa)$/.test(h);
  };
  const literal = (h) => h.startsWith("[") || !!v4(h) || /^[\d.x]+$/.test(h);
  // a public name: NEO resolves it (every address must be public). No answer, or any other answer, is a no.
  let asker = (host) => {
    try {
      const x = new XMLHttpRequest();
      x.open("GET", CHECK + encodeURIComponent(host), false);
      x.send();
      return x.status === 204;
    } catch (_) { return false; }
  };
  const blocked = (url, base) => {
    try {
      const u = new URL(String(url), base);
      if (!["ws:", "wss:", "http:", "https:"].includes(u.protocol)) return true;
      if (local(u.hostname)) return true;
      return !literal(u.hostname) && !asker(u.hostname);
    } catch (_) { return true; }
  };
  const fixed = (o, k, v) => Object.defineProperty(o, k, { value: v, writable: false, configurable: false });
  const guard = (w) => {
    try {
      const Real = w.WebSocket;
      if (!Real || Real.__neo) return;
      const Guarded = function WebSocket(url, protocols) {
        if (blocked(url, w.location.href)) throw new w.DOMException("NEO blocked a WebSocket to a local or private address", "SecurityError");
        return arguments.length > 1 ? new Real(url, protocols) : new Real(url);
      };
      Guarded.prototype = Real.prototype;
      for (const k of ["CONNECTING", "OPEN", "CLOSING", "CLOSED"]) Object.defineProperty(Guarded, k, { value: Real[k] });
      Object.defineProperty(Guarded, "__neo", { value: true });
      fixed(w, "WebSocket", Guarded);
    } catch (_) {}
  };
  guard(self);
  // Workers have a WebSocket of their own: each one starts from a small script that puts this guard in it first and then loads the
  // page's script, with its relative addresses still read from where that script lives
  const prelude = (abs, mod) => {
    const fixUrls = "const __neoBase=" + JSON.stringify(abs) + ";const __neoAbs=(u)=>{try{return new URL(String(u),__neoBase).href}catch(_){return u}};" +
      "{const f=self.fetch;if(f)self.fetch=function(i,o){return f.call(this,typeof i==='string'?__neoAbs(i):i,o)};" +
      "const X=self.XMLHttpRequest&&XMLHttpRequest.prototype.open;if(X)XMLHttpRequest.prototype.open=function(m,u,...r){return X.call(this,m,__neoAbs(u),...r)};" +
      "const I=self.importScripts;if(I)self.importScripts=function(...u){return I.apply(this,u.map(__neoAbs))};}";
    return SOURCE + "\n" + fixUrls + "\n" + (mod ? "import " + JSON.stringify(abs) + ";" : "importScripts(" + JSON.stringify(abs) + ");");
  };
  for (const name of ["Worker", "SharedWorker"]) {
    const Real = self[name];
    if (!Real || Real.__neo) continue;
    const G = function (url, opts) {
      const abs = new URL(String(url), self.location.href).href;
      const mod = !!(opts && typeof opts === "object" && opts.type === "module");
      const blob = new Blob([prelude(abs, mod)], { type: "text/javascript" });
      return new Real(URL.createObjectURL(blob), opts);
    };
    G.prototype = Real.prototype;
    Object.defineProperty(G, "__neo", { value: true });
    fixed(self, name, G);
  }
  // A service worker would outlive the tab with a WebSocket of its own: NEO's tabs do not register any
  if (typeof navigator !== "undefined" && navigator.serviceWorker && navigator.serviceWorker.register) {
    try {
      fixed(Object.getPrototypeOf(navigator.serviceWorker), "register",
        () => Promise.reject(new DOMException("NEO's tabs do not register service workers", "SecurityError")));
    } catch (_) {}
  }
  if (typeof HTMLIFrameElement !== "undefined") {
    // A blank frame made by the page starts without NEO's script: guard it the first time the page reaches into it
    for (const [proto, key] of [[HTMLIFrameElement.prototype, "contentWindow"], [HTMLIFrameElement.prototype, "contentDocument"],
                                [HTMLFrameElement.prototype, "contentWindow"], [HTMLObjectElement.prototype, "contentWindow"]]) {
      const d = Object.getOwnPropertyDescriptor(proto, key);
      if (!d || !d.get) continue;
      Object.defineProperty(proto, key, { configurable: false, enumerable: d.enumerable, get() {
        const r = d.get.call(this);
        try { guard(key === "contentWindow" ? r : r && r.defaultView); } catch (_) {}
        return r;
      } });
    }
    const realOpen = self.open;
    fixed(self, "open", function (...a) {
      const w = realOpen.apply(this, a);
      guard(w);
      return w;
    });
  }
  if (typeof module !== "undefined") module.exports = { blocked, local, prelude, setAsker: (f) => { asker = f; } };
})();
