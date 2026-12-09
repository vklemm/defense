// Unlocks the encrypted deck: key from the QR link (#k=...) or a typed access code (PBKDF2),
// checked against enc/check.bin, then handed to the service worker (sw.js), which decrypts everything under app/.
// The key is stored as raw bytes (not a CryptoKey: iOS cannot always read stored CryptoKeys in a service worker)
// and also posted to the worker directly. A loop guard stops and explains instead of bouncing forever.
const SALT = 'ef03cff097a53c2b0b62fea890c27e2f', ITER = 600000, VERSION = '9804a6372551'
const BASE = '/defense/'
const $ = (id) => document.getElementById(id)
const say = (t) => { $('msg').textContent = t }
const fail = (t) => { $('err').textContent = t }
const unb64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
const hex = (h) => Uint8Array.from(h.match(/../g).map(x => parseInt(x, 16)))
const REASONS = { nokey: 'the decryption worker had no key', decrypt: 'the decryption worker could not decrypt the deck', fetch: 'a file could not be downloaded' }

// IndexedDB: the service worker reads the same store
const db = () => new Promise((res, rej) => {
  const r = indexedDB.open('deck', 1)
  r.onupgradeneeded = () => r.result.createObjectStore('kv')
  r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error)
})
const idb = async (mode, fn) => { const d = await db(); return new Promise((res, rej) => { const t = d.transaction('kv', mode); const q = fn(t.objectStore('kv')); t.oncomplete = () => res(q?.result); t.onerror = () => rej(t.error) }) }

async function works(raw) {
  try {
    const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt'])
    const buf = new Uint8Array(await (await fetch(`${BASE}enc/check.bin?v=${VERSION}`, { cache: 'no-cache' })).arrayBuffer())
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12))
    return new TextDecoder().decode(pt) === 'deck-ok'
  } catch { return false }
}
async function fromPass(pass) {
  const b = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass.toLowerCase().replace(/[^a-z0-9]/g, '')), 'PBKDF2', false, ['deriveBits'])
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: hex(SALT), iterations: ITER }, b, 256))
}

// ---------------------------------------------------------------- loop guard
const LOOP = 'deck-opens'
const recent = () => JSON.parse(sessionStorage.getItem(LOOP) || '[]').filter(t => Date.now() - t < 30000)
function looping() { return recent().length >= 3 }
function diagnose(reason) {
  say('The deck could not be opened in this browser.')
  fail(`Reason: ${REASONS[reason] ?? reason ?? 'unknown'}. Browser: ${navigator.userAgent.replace(/^Mozilla\/5\.0 /, '').slice(0, 140)}. Worker: ${navigator.serviceWorker?.controller ? 'active' : 'not controlling'}.`)
  $('retry').style.display = 'block'
  $('retry').onclick = () => { sessionStorage.removeItem(LOOP); location.replace(BASE) }
}

async function open(raw) {
  await idb('readwrite', s => { s.put(raw, 'raw'); s.delete('key') }).catch(() => {})
  const reg = await navigator.serviceWorker.ready
  // hand the key over directly as well, and wait until the worker has it
  await new Promise((res) => {
    const ch = new MessageChannel()
    ch.port1.onmessage = () => res()
    reg.active.postMessage({ type: 'key', raw }, [ch.port2])
    setTimeout(res, 1500)
  })
  sessionStorage.setItem(LOOP, JSON.stringify([...recent(), Date.now()]))
  location.replace(`${BASE}app/`)
}

async function main() {
  if (!('serviceWorker' in navigator) || !crypto?.subtle) {
    say('This browser cannot open the deck. Please open the link in Safari or Chrome (not inside another app).')
    return
  }
  navigator.serviceWorker.register(`${BASE}sw.js`, { scope: BASE })
  const params = new URLSearchParams(location.search)
  const reason = params.get('e')
  const k = new URLSearchParams(location.hash.slice(1)).get('k')
  history.replaceState(null, '', BASE) // never leave the key in the address bar or history

  // the worker bounced us back, or GitHub served this page for app/ (worker not intercepting yet)
  const bounced = reason || location.pathname.startsWith(`${BASE}app/`)
  if (bounced && looping()) return diagnose(reason ?? 'the decryption worker is not intercepting requests')

  if (k) {
    const raw = unb64url(k)
    if (await works(raw)) return open(raw)
    fail('This link does not match the current deck.')
  } else {
    const saved = await idb('readonly', s => s.get('raw')).catch(() => null)
    if (saved && await works(saved)) return open(saved)
  }
  say('Scan the QR code from the talk, or enter the access code shown on the slide.')
  $('f').classList.add('on')
  $('f').onsubmit = async (e) => {
    e.preventDefault(); fail(''); say('Checking…')
    const raw = await fromPass($('pw').value)
    if (await works(raw)) { sessionStorage.removeItem(LOOP); return open(raw) }
    say('Enter the access code shown on the slide.'); fail('Wrong access code.')
  }
}
main()
