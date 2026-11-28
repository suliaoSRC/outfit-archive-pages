import { createDecipheriv } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";

const [input, output] = process.argv.slice(2);
const secret = process.env.OUTFIT_BUILD_KEY || "";
if (!input || !output || !/^[a-f0-9]{64}$/.test(secret)) {
  throw new Error("The encrypted Pages release requires a configured build key.");
}
const source = resolve(input);
const destination = resolve(output);
if (source === destination) throw new Error("Use a separate build output.");
const key = Buffer.from(secret, "hex");
const { release, protectedIndex } = JSON.parse(await readFile(resolve(source, "release.json")));
if (!/^[a-f0-9]{20}$/.test(release)) throw new Error("Invalid release.");

function open(name, data) {
  const decipher = createDecipheriv("aes-256-gcm", key, data.subarray(0, 12));
  decipher.setAAD(Buffer.from(`${release}/${name}`));
  decipher.setAuthTag(data.subarray(-16));
  return Buffer.concat([decipher.update(data.subarray(12, -16)), decipher.final()]);
}

const files = Object.entries(JSON.parse(open("manifest", Buffer.from(protectedIndex, "base64"))));
const chunks = new Map();
for (const [name, [block, offset, length]] of files) {
  if (!/^(?:[a-z0-9-]+\/)*[a-z0-9-]+\.(?:html|css|js|webp|mp3)$/.test(name)
    || !/^chunk-\d{2}\.bin$/.test(block)
    || !Number.isSafeInteger(offset) || offset < 0
    || !Number.isSafeInteger(length) || length < 29) {
    throw new Error("Invalid file record.");
  }
  if (!chunks.has(block)) chunks.set(block, await readFile(resolve(source, "locked", release, block)));
  const data = chunks.get(block).subarray(offset, offset + length);
  if (data.length !== length) throw new Error("Incomplete file record.");
  const target = resolve(destination, name);
  await mkdir(dirname(target), { recursive: true });
  await writeFile(target, open(name, data), { flag: "wx" });
}

// Retire registrations from the first release and preserve already bookmarked links.
await writeFile(resolve(destination, "unlock-sw.js"), `
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    await self.clients.claim();
    await self.registration.unregister();
  })());
});
`);
await mkdir(resolve(destination, "play"));
await writeFile(resolve(destination, "play/index.html"),
  '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta http-equiv="refresh" content="0; url=../"><title>穿搭典藏</title><a href="../">打开穿搭典藏</a></html>');
console.log(`Built ${files.length} Pages resources.`);
