// Decrypting proxy: requests under app/ are served from enc/<path>.bin (AES-256-GCM, iv || ciphertext || tag).
// The key comes from the loader: posted directly (kept in memory) and stored as raw bytes in IndexedDB
// (for when the worker restarts). Without a usable key, app/ sends you back to the loader with a reason.
const BASE = new URL('./', self.registration.scope).pathname
const APP = BASE + 'app/'
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', mjs: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', json: 'application/json', svg: 'image/svg+xml', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', ico: 'image/x-icon', woff2: 'font/woff2', woff: 'font/woff', ttf: 'font/ttf', txt: 'text/plain; charset=utf-8', pdf: 'application/pdf', mp4: 'video/mp4', webm: 'video/webm', webmanifest: 'application/manifest+json' }

self.addEventListener('install', () => self.skipWaiting())
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()))

let memKey = null // CryptoKey from the last postMessage
const importRaw = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt'])

self.addEventListener('message', (e) => {
  if (e.data?.type !== 'key') return
  e.waitUntil(importRaw(e.data.raw).then(k => { memKey = k }).catch(() => {}).finally(() => e.ports[0]?.postMessage('ok')))
})

function storedRaw() {
  return new Promise((res) => {
    try {
      const r = indexedDB.open('deck', 1)
      r.onupgradeneeded = () => r.result.createObjectStore('kv')
      r.onerror = () => res(null)
      r.onsuccess = () => {
        try {
          const q = r.result.transaction('kv').objectStore('kv').get('raw')
          q.onsuccess = () => res(q.result ?? null); q.onerror = () => res(null)
        } catch { res(null) }
      }
    } catch { res(null) }
  })
}
async function getKey() {
  if (memKey) return memKey
  const raw = await storedRaw()
  if (raw) { try { memKey = await importRaw(raw) } catch {} }
  return memKey
}

self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url)
  if (u.origin !== location.origin || !u.pathname.startsWith(APP)) return
  e.respondWith(serve(u, e.request))
})

const back = (reason) => Response.redirect(`${BASE}?e=${reason}`, 302)

async function serve(u, req) {
  const key = await getKey()
  const isDoc = req.mode === 'navigate'
  if (!key) return isDoc ? back('nokey') : new Response('no key', { status: 403 })
  let rel = decodeURIComponent(u.pathname.slice(APP.length))
  if (!rel || rel.endsWith('/')) rel += 'index.html'
  let r
  try {
    r = await fetch(`${BASE}enc/${rel}.bin`, { cache: isDoc || rel.endsWith('.html') ? 'no-cache' : 'default' })
    if (!r.ok && isDoc) { rel = 'index.html'; r = await fetch(`${BASE}enc/index.html.bin`, { cache: 'no-cache' }) }
  } catch { return isDoc ? back('fetch') : new Response('offline', { status: 503 }) }
  if (!r.ok) return new Response('not found', { status: 404 })
  const buf = new Uint8Array(await r.arrayBuffer())
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12))
    const ext = rel.split('.').pop().toLowerCase()
    return new Response(pt, { headers: { 'content-type': TYPES[ext] ?? 'application/octet-stream', 'cache-control': 'no-store' } })
  } catch {
    // deck was re-encrypted with another key: forget this one
    memKey = null
    return isDoc ? back('decrypt') : new Response('cannot decrypt', { status: 500 })
  }
}
