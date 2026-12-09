// Decrypting proxy: requests under app/ are served from enc/<path>.bin (AES-256-GCM, iv || ciphertext || tag)
// with the key the loader stored in IndexedDB. Without the key, app/ sends you back to the loader.
const BASE = new URL('./', self.registration.scope).pathname
const APP = BASE + 'app/'
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', mjs: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', json: 'application/json', svg: 'image/svg+xml', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', ico: 'image/x-icon', woff2: 'font/woff2', woff: 'font/woff', ttf: 'font/ttf', txt: 'text/plain; charset=utf-8', pdf: 'application/pdf', mp4: 'video/mp4', webm: 'video/webm', webmanifest: 'application/manifest+json' }

self.addEventListener('install', () => self.skipWaiting())
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()))

let keyP
const getKey = () => keyP ??= new Promise((res) => {
  const r = indexedDB.open('deck', 1)
  r.onupgradeneeded = () => r.result.createObjectStore('kv')
  r.onerror = () => res(null)
  r.onsuccess = () => { const q = r.result.transaction('kv').objectStore('kv').get('key'); q.onsuccess = () => res(q.result ?? null); q.onerror = () => res(null) }
}).then(k => { if (!k) keyP = undefined; return k })

self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url)
  if (u.origin !== location.origin || !u.pathname.startsWith(APP)) return
  e.respondWith(serve(u, e.request))
})

async function serve(u, req) {
  keyP = undefined // the loader may have stored a new key since
  const key = await getKey()
  if (!key) return Response.redirect(BASE, 302)
  let rel = decodeURIComponent(u.pathname.slice(APP.length))
  if (!rel || rel.endsWith('/')) rel += 'index.html'
  const isDoc = req.mode === 'navigate' || rel.endsWith('.html')
  let r = await fetch(`${BASE}enc/${rel}.bin`, { cache: isDoc ? 'no-cache' : 'default' })
  if (!r.ok && isDoc) { rel = 'index.html'; r = await fetch(`${BASE}enc/index.html.bin`, { cache: 'no-cache' }) }
  if (!r.ok) return new Response('not found', { status: 404 })
  const buf = new Uint8Array(await r.arrayBuffer())
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12))
    const ext = rel.split('.').pop().toLowerCase()
    return new Response(pt, { headers: { 'content-type': TYPES[ext] ?? 'application/octet-stream', 'cache-control': 'no-store' } })
  } catch {
    // deck was re-encrypted with a new key: forget the old one and go back to the loader
    return Response.redirect(BASE, 302)
  }
}
