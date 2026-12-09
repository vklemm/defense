// Unlocks the encrypted deck: key from the QR link (#k=...) or a typed access code (PBKDF2),
// checked against enc/check.bin, handed to the service worker (sw.js), which decrypts everything under app/.
const SALT = 'ef03cff097a53c2b0b62fea890c27e2f', ITER = 600000, VERSION = '55759273a187'
const BASE = '/defense/'
const $ = (id) => document.getElementById(id)
const say = (t) => { $('msg').textContent = t }
const fail = (t) => { $('err').textContent = t }
const unb64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
const hex = (h) => Uint8Array.from(h.match(/../g).map(x => parseInt(x, 16)))

// IndexedDB: the service worker reads the same store
const db = () => new Promise((res, rej) => {
  const r = indexedDB.open('deck', 1)
  r.onupgradeneeded = () => r.result.createObjectStore('kv')
  r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error)
})
const idb = async (mode, fn) => { const d = await db(); return new Promise((res, rej) => { const t = d.transaction('kv', mode); const q = fn(t.objectStore('kv')); t.oncomplete = () => res(q?.result); t.onerror = () => rej(t.error) }) }

async function works(key) {
  try {
    const buf = new Uint8Array(await (await fetch(`${BASE}enc/check.bin?v=${VERSION}`, { cache: 'no-cache' })).arrayBuffer())
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12))
    return new TextDecoder().decode(pt) === 'deck-ok'
  } catch { return false }
}
const importRaw = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt'])
async function fromPass(pass) {
  const b = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass.toLowerCase().replace(/[^a-z0-9]/g, '')), 'PBKDF2', false, ['deriveBits'])
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: hex(SALT), iterations: ITER }, b, 256))
}

async function open(key) {
  await idb('readwrite', s => s.put(key, 'key'))
  await navigator.serviceWorker.ready
  location.replace(`${BASE}app/`)
}

async function main() {
  if (!('serviceWorker' in navigator) || !crypto?.subtle) { say('This browser cannot open the deck (needs a recent browser over https).'); return }
  navigator.serviceWorker.register(`${BASE}sw.js`, { scope: BASE })

  const k = new URLSearchParams(location.hash.slice(1)).get('k')
  history.replaceState(null, '', location.pathname) // never leave the key in the address bar or history
  if (k) {
    try {
      const key = await importRaw(unb64url(k))
      if (await works(key)) return open(key)
    } catch {}
    fail('This link does not match the current deck.')
  } else {
    const saved = await idb('readonly', s => s.get('key')).catch(() => null)
    if (saved && await works(saved)) return open(saved)
  }
  say('Scan the QR code from the talk, or enter the access code shown on the slide.')
  $('f').classList.add('on')
  $('f').onsubmit = async (e) => {
    e.preventDefault(); fail(''); say('Checking…')
    const key = await importRaw(await fromPass($('pw').value))
    if (await works(key)) return open(key)
    say('Enter the access code shown on the slide.'); fail('Wrong access code.')
  }
}
main()
