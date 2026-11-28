const root = new URL(self.registration.scope);
const protectedBase = new URL("play/", root).pathname;
const maxChunks = 4;
const chunks = new Map();
const inFlight = new Map();
const utf8 = new TextDecoder();
const aad = new TextEncoder();
const databaseName = `invitation-key:${root.pathname}`;
let current;
let keyRead;

self.addEventListener("install", (event) =>
  event.waitUntil(self.skipWaiting()),
);
self.addEventListener("activate", (event) =>
  event.waitUntil(self.clients.claim()),
);

function database() {
  return new Promise((resolve, reject) => {
    const opening = indexedDB.open(databaseName, 1);
    opening.onupgradeneeded = () =>
      opening.result.createObjectStore("sessions");
    opening.onsuccess = () => resolve(opening.result);
    opening.onerror = () => reject(opening.error);
  });
}

async function storedKey(key) {
  const db = await database();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction("sessions", key ? "readwrite" : "readonly");
      const store = tx.objectStore("sessions");
      const op = key ? store.put(key, "active") : store.get("active");
      tx.oncomplete = () => resolve(op.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

function unbase64(value) {
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

async function decrypt(key, release, name, ciphertext) {
  return crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: ciphertext.slice(0, 12),
      additionalData: aad.encode(`${release}/${name}`),
      tagLength: 128,
    },
    key,
    ciphertext.slice(12),
  );
}

async function openManifest(key) {
  const response = await fetch(new URL("release.json", root), {
    cache: "no-cache",
  });
  if (!response.ok) throw new Error("Missing release.");
  const { release, protectedIndex } = await response.json();
  if (!/^[a-f0-9]{16,32}$/.test(release)) throw new Error("Invalid release.");
  const data = await decrypt(
    key,
    release,
    "manifest",
    unbase64(protectedIndex),
  );
  const index = JSON.parse(utf8.decode(data));
  if (!index["index.html"]) throw new Error("Invalid index.");
  return { key, release, index };
}

function manifest() {
  if (current) return current;
  keyRead ??= storedKey()
    .then((key) => (key ? openManifest(key) : null))
    .then((value) => {
      current = value;
      keyRead = null;
      return value;
    })
    .catch(() => {
      keyRead = null;
      return null;
    });
  return keyRead;
}

self.addEventListener("message", (event) => {
  const respond = event.ports[0];
  if (!respond || !event.source?.url) return;
  const sender = new URL(event.source.url);
  if (
    sender.origin !== root.origin ||
    ![root.pathname, `${root.pathname}index.html`].includes(sender.pathname)
  )
    return;
  event.waitUntil(
    (async () => {
      try {
        if (event.data?.action === "open") {
          if (!/^[a-f0-9]{64}$/.test(event.data.token))
            throw new Error("Invalid invite.");
          const bytes = Uint8Array.from(event.data.token.match(/../g), (hex) =>
            parseInt(hex, 16),
          );
          const key = await crypto.subtle.importKey(
            "raw",
            bytes,
            "AES-GCM",
            false,
            ["decrypt"],
          );
          const authorized = await openManifest(key);
          await storedKey(key);
          current = authorized;
        } else if (event.data?.action !== "resume" || !(await manifest()))
          throw new Error("Invitation required.");
        respond.postMessage({ ok: true });
      } catch {
        respond.postMessage({ ok: false });
      }
    })(),
  );
});

function remember(url, pack) {
  chunks.delete(url);
  chunks.set(url, pack);
  if (chunks.size > maxChunks) chunks.delete(chunks.keys().next().value);
}

async function ciphertext(release, block, start, length) {
  if (
    !Number.isSafeInteger(start) ||
    !Number.isSafeInteger(length) ||
    start < 0 ||
    length < 29 ||
    !/^chunk-\d{2}\.bin$/.test(block)
  ) {
    throw new Error("Invalid file record.");
  }
  const url = new URL(`locked/${release}/${block}`, root).href;
  if (chunks.has(url)) {
    const pack = chunks.get(url);
    remember(url, pack);
    return pack.slice(start, start + length);
  }
  if (inFlight.has(url)) {
    const pack = await inFlight.get(url);
    if (pack) return pack.slice(start, start + length);
  }
  let partial;
  const fetched = (async () => {
    const response = await fetch(url, {
      headers: { Range: `bytes=${start}-${start + length - 1}` },
    });
    if (!response.ok) throw new Error("Asset unavailable.");
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (response.status === 206) {
      partial = bytes;
      return null;
    }
    remember(url, bytes);
    return bytes;
  })();
  inFlight.set(url, fetched);
  try {
    const pack = await fetched;
    return pack ? pack.slice(start, start + length) : partial;
  } finally {
    if (inFlight.get(url) === fetched) inFlight.delete(url);
  }
}

const safeHeaders = {
  "Cache-Control": "private, no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Robots-Tag": "noindex,nofollow,noarchive",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
};

async function deliver(request, name) {
  const session = await manifest();
  if (!session) {
    if (request.mode === "navigate") return Response.redirect(root.href, 302);
    return new Response("Invitation required.", {
      status: 403,
      headers: safeHeaders,
    });
  }
  if (!Object.hasOwn(session.index, name))
    return new Response("Not found.", { status: 404, headers: safeHeaders });
  const [block, start, length, type] = session.index[name];
  try {
    const encrypted = await ciphertext(session.release, block, start, length);
    if (encrypted.length !== length) throw new Error("Incorrect asset length.");
    const plaintext = await decrypt(
      session.key,
      session.release,
      name,
      encrypted,
    );
    return new Response(request.method === "HEAD" ? null : plaintext, {
      headers: { ...safeHeaders, "Content-Type": type },
    });
  } catch {
    return new Response("Could not load the collection.", {
      status: 502,
      headers: safeHeaders,
    });
  }
}

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== root.origin || !url.pathname.startsWith(protectedBase))
    return;
  const name = url.pathname.slice(protectedBase.length) || "index.html";
  if (!["GET", "HEAD"].includes(event.request.method)) return;
  event.respondWith(deliver(event.request, name));
});
