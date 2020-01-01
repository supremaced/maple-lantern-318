import { createDecipheriv, hkdfSync } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, open as fopen } from 'node:fs/promises';
import { dirname, join, resolve, sep } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { createBrotliDecompress } from 'node:zlib';

export const V = 1, H = 32, C = 262144, T = 16;
export const sub = (k, h, l) => Buffer.from(hkdfSync('sha256', k, h, l, 32));
export const iv = (i, z) => { const b = Buffer.alloc(12); b.writeUInt32BE(i, 4); b[11] = z ? 1 : 0; return b; };

export class Reader {
  constructor(s) { this.s = s[Symbol.asyncIterator](); this.q = []; this.n = 0; }
  async fill(n) {
    while (this.n < n) {
      const r = await this.s.next();
      if (r.done) return false;
      this.q.push(r.value); this.n += r.value.length;
    }
    return true;
  }
  async take(n) {
    if (!await this.fill(n)) throw new Error('short');
    const b = this.q.length === 1 ? this.q[0] : Buffer.concat(this.q);
    this.q = b.length > n ? [b.subarray(n)] : []; this.n = b.length - n;
    return b.subarray(0, n);
  }
}

export const open = (k, l) => async function* (s) {
  const r = new Reader(s), h = Buffer.from(await r.take(H));
  if (h[0] !== V) throw new Error('version');
  const x = sub(k, h, l);
  for (let i = 0, z = false; !z; i++) {
    const c = await r.take(C + T);
    z = !await r.fill(1);
    const d = createDecipheriv('aes-256-gcm', x, iv(i, z), { authTagLength: T });
    d.setAuthTag(c.subarray(C));
    const p = Buffer.concat([d.update(c.subarray(0, C)), d.final()]), n = p.readUInt32BE(0);
    if (n > C - 4) throw new Error('size');
    if (n) yield p.subarray(4, 4 + n);
  }
};

export const unpack = (dir) => async (s) => {
  const root = resolve(dir), r = new Reader(s);
  await mkdir(root, { recursive: true, mode: 0o700 });
  for (;;) {
    const j = (await r.take(4)).readUInt32BE(0);
    if (!j) break;
    const e = JSON.parse((await r.take(j)).toString()), p = resolve(root, e.p);
    if (!p.startsWith(root + sep)) throw new Error('path');
    await mkdir(dirname(p), { recursive: true, mode: 0o700 });
    const f = await fopen(p, 'wx', e.x ? 0o700 : 0o600);
    try {
      for (let n = e.s; n > 0;) { const b = await r.take(Math.min(n, 1 << 20)); await f.writeFile(b); n -= b.length; }
    } finally { await f.close(); }
  }
  if (await r.fill(1)) throw new Error('tail');
};

export const load = (file, k, l, dir) => pipeline(createReadStream(file), open(k, l), createBrotliDecompress(), unpack(dir));

if (process.argv[2] === '0' && (process.argv[1] || '').endsWith('a.mjs')) {
  try {
    const k = Buffer.from((process.env.K || '').trim(), 'hex');
    if (k.length !== 32) throw new Error('key');
    await load('a.bin', k, 'p', join(process.env.RUNNER_TEMP, '0'));
  } catch { process.exitCode = 1; }
}
