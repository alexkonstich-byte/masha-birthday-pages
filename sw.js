// Service worker for the private copy of the quest.
// Every file of the site lives in /e/ encrypted (AES-256-GCM). The key comes from the link
// (the part after "#", which browsers never send to the server) and is kept only on this device.
// This worker answers requests like /quest.html or /media/x.jpg by fetching the matching
// /e/<hmac>.bin and decrypting it in the browser.
const PUBLIC = new Set(["/", "/index.html", "/sw.js", "/favicon.svg", "/favicon.ico", "/apple-touch-icon.png", "/CNAME", "/404.html"]);
const TYPES = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", json: "application/json; charset=utf-8",
  css: "text/css; charset=utf-8", svg: "image/svg+xml", jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", webp: "image/webp", gif: "image/gif" };
const enc = new TextEncoder();
let keys = null;          // { aes, mac }

async function derive(raw){
  const sub = async label => new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array([...raw, ...enc.encode(label)])));
  return {
    aes: await crypto.subtle.importKey("raw", await sub("enc"), "AES-GCM", false, ["decrypt"]),
    mac: await crypto.subtle.importKey("raw", await sub("name"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
  };
}
function b64urlToBytes(s){
  s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
}
// tiny IndexedDB store, so the key survives the worker being stopped and restarted
function db(){
  return new Promise((ok, fail) => {
    const r = indexedDB.open("quest-key", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("k");
    r.onsuccess = () => ok(r.result); r.onerror = () => fail(r.error);
  });
}
async function idb(mode, fn){
  const d = await db();
  return new Promise((ok, fail) => { const t = d.transaction("k", mode); const q = fn(t.objectStore("k")); t.oncomplete = () => ok(q && q.result); t.onerror = () => fail(t.error); });
}
async function getKeys(){
  if (keys) return keys;
  const raw = await idb("readonly", s => s.get("raw")).catch(() => null);
  if (raw) keys = await derive(raw);
  return keys;
}
async function fileName(path){
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", keys.mac, enc.encode(path)));
  return [...sig.slice(0, 16)].map(b => b.toString(16).padStart(2, "0")).join("") + ".bin";
}

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("message", e => {
  const port = e.ports[0];
  (async () => {
    if (e.data && e.data.type === "key") {
      const raw = b64urlToBytes(e.data.key);
      const k = await derive(raw);
      // check the key on a known file before keeping it
      const prev = keys; keys = k;
      const res = await fetch("/e/" + await fileName("/card.html"), { cache: "no-store" });
      const buf = new Uint8Array(await res.arrayBuffer());
      try { await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, k.aes, buf.slice(12)); }
      catch { keys = prev; throw new Error("wrong key"); }
      await idb("readwrite", s => s.put(raw, "raw"));
      port && port.postMessage({ ok: true });
    } else if (e.data && e.data.type === "forget") {
      keys = null; await idb("readwrite", s => s.delete("raw")).catch(() => {});
      port && port.postMessage({ ok: true });
    }
  })().catch(err => port && port.postMessage({ ok: false, error: String(err) }));
});

self.addEventListener("fetch", e => {
  const url = new URL(e.request.url);
  if (url.origin !== location.origin || e.request.method !== "GET") return;
  let path; try { path = decodeURIComponent(url.pathname); } catch { return; }
  if (PUBLIC.has(path) || path.startsWith("/e/")) return;
  e.respondWith((async () => {
    if (!(await getKeys())) return Response.redirect("/", 302);
    const res = await fetch("/e/" + await fileName(path));
    if (!res.ok) return new Response("Not found", { status: 404 });
    const buf = new Uint8Array(await res.arrayBuffer());
    let plain;
    try { plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, keys.aes, buf.slice(12)); }
    catch { return new Response("Wrong key", { status: 403 }); }
    const ext = (path.split(".").pop() || "").toLowerCase();
    return new Response(plain, { headers: { "Content-Type": TYPES[ext] || "application/octet-stream", "Cache-Control": "no-cache" } });
  })());
});
