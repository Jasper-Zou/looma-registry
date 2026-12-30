/**
 * Looma Plugin Registry PR & CI Security Validator (zero third-party dependencies).
 *
 * Verifies (M1-S4 hardened):
 * 1. `registry.json` schema v1 structure, strict plugin ID allowlist (no dot-prefix/Windows reserved),
 *    SemVer, HTTPS URLs, allowed categories & capabilities, and `official: true` repo/downloadUrl whitelist!
 * 2. Unless `--offline` is passed: downloads every plugin `.zip` with manual per-hop HTTPS-only &
 *    anti-SSRF redirect validation, verifies exact SHA-256 checksum & size, scans ZIP entries with
 *    cumulative 20 MB uncompressed bomb protection, EOCD comment-length validation, symlink/Zip-Slip
 *    rejection, macOS `__MACOSX/` metadata skipping, verifies `manifest.main` & `manifest.styles` exist
 *    inside the archive, and enforces `manifest.id`, `manifest.version`, `manifest.apiVersion`, and
 *    `manifest.capabilities` consistency!
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import zlib from 'node:zlib';

const MAX_ZIP_BYTES = 20 * 1024 * 1024;
const MAX_REDIRECT_HOPS = 5;
const OFFICIAL_REPO_PREFIX = 'https://github.com/Jasper-Zou/looma-official-plugins';
const VALID_PLUGIN_ID_RE = /^[a-z0-9](?:[a-z0-9._-]{1,62}[a-z0-9])?$/;
const WINDOWS_RESERVED_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

const ALLOWED_CATEGORIES = new Set([
  'editor',
  'theme',
  'shell',
  'living-doc',
  'productivity',
  'other',
]);
const ALLOWED_CAPABILITIES = new Set([
  'style.tokens',
  'ui.slot',
  'ui.shell',
  'doc.widget',
  'doc.pipeline',
  'view.provider',
  'vfs.read',
  'vfs.write',
  'index.extract',
  'command.deeplink',
  'net.fetch',
]);

const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  CRC32_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function assertValidPluginId(id) {
  if (
    typeof id !== 'string' ||
    !VALID_PLUGIN_ID_RE.test(id) ||
    id.includes('..') ||
    id.toLowerCase() === '.staging' ||
    WINDOWS_RESERVED_RE.test(id)
  ) {
    throw new Error(`Invalid or unsafe plugin id: "${id}"`);
  }
}

function isPrivateOrLoopbackHost(hostname) {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost') || host === '0.0.0.0') {
    return true;
  }
  // Strictly gate IPv6 prefix checks with `host.includes(':')` so public domains like `fdroid.org` / `fcdn.*`
  // are never falsely blocked, while blocking `[::]`, `[::1]`, `fe80::/10`, `fc00::/7`, and ALL `::ffff:*`
  // (including WHATWG URL hex-canonicalized `[::ffff:7f00:1]` from `[::ffff:127.0.0.1]`).
  if (host.includes(':')) {
    if (
      /^[0:]+$/.test(host) ||
      /^[0:]+:0*1$/.test(host) ||
      host.startsWith('::ffff:') ||
      /^0*(?::0*){4}:ffff:/.test(host) ||
      /^fe[89ab][0-9a-f]:/.test(host) ||
      /^f[cd][0-9a-f]{2}:/.test(host)
    ) {
      return true;
    }
    return false;
  }
  const ipVer = net.isIP(host);
  if (ipVer === 4) {
    const parts = host.split('.').map(Number);
    const [a, b] = parts;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

function assertSafeHttpsUrl(rawUrl, contextLabel) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error(`${contextLabel} has invalid URL: "${rawUrl}"`);
  }
  if (u.protocol !== 'https:') {
    throw new Error(`${contextLabel} must use https:// (got "${u.protocol}" in "${rawUrl}")`);
  }
  if (isPrivateOrLoopbackHost(u.hostname)) {
    throw new Error(`${contextLabel} points to private/loopback host: "${u.hostname}"`);
  }
  return u;
}

function isIgnoredArchiveNoise(normPath) {
  if (!normPath) return true;
  if (normPath === '__MACOSX' || normPath.startsWith('__MACOSX/')) return true;
  const base = normPath.split('/').pop() || '';
  if (base === '.DS_Store' || base === 'Thumbs.db' || base.startsWith('._')) return true;
  return false;
}

function readZipContentsSafely(zipBuf) {
  if (zipBuf.length < 22) throw new Error('ZIP archive too small');
  if (zipBuf.length > MAX_ZIP_BYTES) throw new Error('ZIP exceeds 20 MB limit');

  const minPos = Math.max(0, zipBuf.length - 65557);
  let eocdPos = -1;
  for (let i = zipBuf.length - 22; i >= minPos; i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      const commentLen = zipBuf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === zipBuf.length) {
        eocdPos = i;
        break;
      }
    }
  }
  if (eocdPos < 0) throw new Error('Missing valid ZIP EOCD signature');

  const entryCount = zipBuf.readUInt16LE(eocdPos + 10);
  const cdSize = zipBuf.readUInt32LE(eocdPos + 12);
  const cdOffset = zipBuf.readUInt32LE(eocdPos + 16);
  if (entryCount === 0 || entryCount > 500) {
    throw new Error(`Invalid ZIP entry count: ${entryCount}`);
  }
  if (cdOffset + cdSize > zipBuf.length) {
    throw new Error('Corrupted ZIP central directory bounds');
  }

  let cursor = cdOffset;
  const cdEnd = cdOffset + cdSize;
  const rawFiles = new Map();
  let totalUncompressed = 0;

  for (let i = 0; i < entryCount; i++) {
    if (cursor + 46 > cdEnd || zipBuf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error('Corrupted ZIP central directory entry');
    }
    const method = zipBuf.readUInt16LE(cursor + 10);
    const expectedCrc = zipBuf.readUInt32LE(cursor + 16);
    const compSize = zipBuf.readUInt32LE(cursor + 20);
    const uncompSize = zipBuf.readUInt32LE(cursor + 24);
    const nameLen = zipBuf.readUInt16LE(cursor + 28);
    const extraLen = zipBuf.readUInt16LE(cursor + 30);
    const commentLen = zipBuf.readUInt16LE(cursor + 32);
    const extAttrs = zipBuf.readUInt32LE(cursor + 38);
    const lfhOffset = zipBuf.readUInt32LE(cursor + 42);
    if (cursor + 46 + nameLen + extraLen + commentLen > cdEnd) {
      throw new Error('Truncated ZIP central directory header');
    }
    const name = zipBuf.subarray(cursor + 46, cursor + 46 + nameLen).toString('utf8');
    cursor += 46 + nameLen + extraLen + commentLen;

    if (name.includes('\0')) {
      throw new Error('Blocked NUL byte in ZIP entry name');
    }
    if (((extAttrs >>> 16) & 0o170000) === 0o120000) {
      throw new Error(`Blocked symlink entry in ZIP: ${name}`);
    }
    const norm = name.replace(/\\/g, '/').replace(/^\/+/, '');
    if (
      name.startsWith('/') ||
      name.startsWith('\\') ||
      /^[a-zA-Z]:/.test(norm) ||
      norm.split('/').includes('..')
    ) {
      throw new Error(`Blocked Zip-Slip path: ${name}`);
    }
    if (norm.endsWith('/') || isIgnoredArchiveNoise(norm)) continue;

    if (lfhOffset + 30 > zipBuf.length || zipBuf.readUInt32LE(lfhOffset) !== 0x04034b50) {
      throw new Error(`Corrupted local header for ${name}`);
    }
    const lNameLen = zipBuf.readUInt16LE(lfhOffset + 26);
    const lExtraLen = zipBuf.readUInt16LE(lfhOffset + 28);
    const dataStart = lfhOffset + 30 + lNameLen + lExtraLen;
    if (dataStart + compSize > zipBuf.length) {
      throw new Error(`Truncated ZIP entry payload for ${name}`);
    }

    const remaining = MAX_ZIP_BYTES - totalUncompressed;
    if (uncompSize > remaining) {
      throw new Error(`ZIP uncompressed payload exceeds 20 MB cumulative limit at ${name}`);
    }
    const comp = zipBuf.subarray(dataStart, dataStart + compSize);
    let data;
    if (method === 0) {
      if (comp.length > remaining) {
        throw new Error(`ZIP entry exceeds 20 MB cumulative limit: ${name}`);
      }
      data = Buffer.from(comp);
    } else if (method === 8) {
      data = zlib.inflateRawSync(comp, { maxOutputLength: Math.max(1, remaining) });
      if (data.length > remaining) {
        throw new Error(`ZIP decompressed payload exceeds 20 MB cumulative limit at ${name}`);
      }
    } else {
      throw new Error(`Unsupported ZIP method ${method}`);
    }

    totalUncompressed += data.length;
    if (totalUncompressed > MAX_ZIP_BYTES) {
      throw new Error('ZIP cumulative decompressed size exceeds 20 MB bomb limit');
    }
    if (crc32(data) !== expectedCrc) {
      throw new Error(`CRC-32 mismatch for ${name}`);
    }
    rawFiles.set(norm, data);
  }

  // Normalize optional single top-level wrapper folder (e.g. `my-plugin/manifest.json`)
  const files = new Map();
  let stripPrefix = '';
  if (!rawFiles.has('manifest.json') && rawFiles.size > 0) {
    const keys = Array.from(rawFiles.keys());
    const firstSeg = keys[0].split('/')[0];
    if (firstSeg && keys.every((k) => k.startsWith(`${firstSeg}/`))) {
      stripPrefix = `${firstSeg}/`;
    }
  }
  for (const [k, v] of rawFiles.entries()) {
    files.set(stripPrefix ? k.slice(stripPrefix.length) : k, v);
  }

  const manifestBuf = files.get('manifest.json');
  if (!manifestBuf) throw new Error('ZIP archive is missing manifest.json');
  const manifest = JSON.parse(manifestBuf.toString('utf8'));
  return { manifest, files };
}

function normalizeRelativeAssetPath(rel) {
  if (typeof rel !== 'string' || !rel.trim()) return null;
  const cleaned = rel.trim().replace(/\\/g, '/').replace(/^\.\//, '');
  if (cleaned.startsWith('/') || /^[a-zA-Z]:/.test(cleaned) || cleaned.split('/').includes('..')) {
    return null;
  }
  return cleaned;
}

async function downloadZip(initialUrl) {
  let currentUrl = initialUrl;
  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    assertSafeHttpsUrl(currentUrl, `Download hop ${hop}`);
    const res = await fetch(currentUrl, {
      redirect: 'manual',
      signal: AbortSignal.timeout(30_000),
      headers: { 'User-Agent': 'Looma-Registry-Validator/1.1' },
    });

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location) {
        throw new Error(`HTTP ${res.status} redirect missing Location header at ${currentUrl}`);
      }
      if (hop === MAX_REDIRECT_HOPS) {
        throw new Error(`Exceeded maximum ${MAX_REDIRECT_HOPS} redirects for ${initialUrl}`);
      }
      currentUrl = new URL(location, currentUrl).toString();
      continue;
    }

    if (!res.ok) {
      throw new Error(`HTTP ${res.status} ${res.statusText} for ${currentUrl}`);
    }
    const contentLength = Number(res.headers.get('content-length') || 0);
    if (contentLength > MAX_ZIP_BYTES) {
      throw new Error(`Archive Content-Length exceeds 20 MB limit (${contentLength} bytes)`);
    }
    const ab = await res.arrayBuffer();
    if (ab.byteLength > MAX_ZIP_BYTES) {
      throw new Error(`Archive exceeds 20 MB limit (${ab.byteLength} bytes)`);
    }
    return Buffer.from(ab);
  }
  throw new Error(`Failed to download ${initialUrl}`);
}

async function main() {
  const offline = process.argv.includes('--offline');
  const regPath = path.resolve('registry.json');
  const data = JSON.parse(fs.readFileSync(regPath, 'utf8'));

  if (data.schemaVersion !== 1 || !Array.isArray(data.plugins)) {
    throw new Error('registry.json must have schemaVersion: 1 and plugins: []');
  }
  if (typeof data.updatedAt !== 'string' || Number.isNaN(Date.parse(data.updatedAt))) {
    throw new Error('registry.json must have a valid ISO-8601 updatedAt string');
  }

  const seenIds = new Set();
  for (const entry of data.plugins) {
    assertValidPluginId(entry.id);
    if (seenIds.has(entry.id)) {
      throw new Error(`Duplicate plugin id: ${entry.id}`);
    }
    seenIds.add(entry.id);

    for (const key of ['name', 'description', 'author', 'license', 'apiVersion']) {
      if (typeof entry[key] !== 'string' || !entry[key].trim()) {
        throw new Error(`Plugin "${entry.id}" missing required string field "${key}"`);
      }
    }
    if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(entry.latestVersion)) {
      throw new Error(`Plugin "${entry.id}" has invalid SemVer latestVersion: ${entry.latestVersion}`);
    }
    if (!ALLOWED_CATEGORIES.has(entry.category)) {
      throw new Error(`Plugin "${entry.id}" has invalid category: ${entry.category}`);
    }
    if (!Array.isArray(entry.capabilities)) {
      throw new Error(`Plugin "${entry.id}" must declare capabilities array`);
    }
    for (const cap of entry.capabilities) {
      if (!ALLOWED_CAPABILITIES.has(cap)) {
        throw new Error(`Plugin "${entry.id}" declares unknown capability: ${cap}`);
      }
    }
    assertSafeHttpsUrl(entry.repository, `Plugin "${entry.id}" repository`);
    assertSafeHttpsUrl(entry.downloadUrl, `Plugin "${entry.id}" downloadUrl`);

    // M1-S4: Prevent third-party PRs from forging `official: true` or squatting on `official.*` namespace!
    if (entry.official === true || entry.id.startsWith('official.')) {
      if (entry.official !== true || !entry.id.startsWith('official.')) {
        throw new Error(
          `Plugin "${entry.id}" must have BOTH official: true AND id starting with "official."`,
        );
      }
      const repoOk =
        entry.repository === OFFICIAL_REPO_PREFIX ||
        entry.repository.startsWith(`${OFFICIAL_REPO_PREFIX}/`);
      const dlOk = entry.downloadUrl.startsWith(`${OFFICIAL_REPO_PREFIX}/releases/download/`);
      if (!repoOk || !dlOk) {
        throw new Error(
          `Official plugin "${entry.id}" repository and downloadUrl MUST point to ${OFFICIAL_REPO_PREFIX}`,
        );
      }
    }

    if (!/^[0-9a-f]{64}$/i.test(entry.sha256)) {
      throw new Error(`Plugin "${entry.id}" sha256 must be a 64-character hex digest`);
    }

    if (!offline) {
      console.log(`Verifying download & SHA-256 for ${entry.id}@${entry.latestVersion}…`);
      const buf = await downloadZip(entry.downloadUrl);
      const actualSha = crypto.createHash('sha256').update(buf).digest('hex').toLowerCase();
      if (actualSha !== entry.sha256.toLowerCase()) {
        throw new Error(
          `SHA-256 mismatch for "${entry.id}": expected ${entry.sha256}, actual ${actualSha}`,
        );
      }
      if (typeof entry.sizeBytes === 'number' && entry.sizeBytes !== buf.length) {
        throw new Error(
          `sizeBytes mismatch for "${entry.id}": expected ${entry.sizeBytes}, actual ${buf.length}`,
        );
      }
      const { manifest, files } = readZipContentsSafely(buf);
      if (manifest.id !== entry.id) {
        throw new Error(
          `manifest.json id "${manifest.id}" does not match registry id "${entry.id}"`,
        );
      }
      if (manifest.version !== entry.latestVersion) {
        throw new Error(
          `manifest.json version "${manifest.version}" does not match latestVersion "${entry.latestVersion}"`,
        );
      }
      const manifestApi =
        typeof manifest.apiVersion === 'string' && manifest.apiVersion.trim()
          ? manifest.apiVersion.trim()
          : typeof manifest.engines?.looma === 'string'
            ? manifest.engines.looma.trim()
            : '';
      if (manifestApi !== entry.apiVersion.trim()) {
        throw new Error(
          `manifest.json apiVersion "${manifestApi}" does not match registry apiVersion "${entry.apiVersion}"`,
        );
      }
      const mainRel = normalizeRelativeAssetPath(manifest.main);
      if (!mainRel || !files.has(mainRel)) {
        throw new Error(
          `Plugin "${entry.id}" manifest.main "${manifest.main}" is invalid or missing from ZIP`,
        );
      }
      if (manifest.styles !== undefined) {
        const stylesRel = normalizeRelativeAssetPath(manifest.styles);
        if (!stylesRel || !files.has(stylesRel)) {
          throw new Error(
            `Plugin "${entry.id}" manifest.styles "${manifest.styles}" is invalid or missing from ZIP`,
          );
        }
      }
      const manifestCaps = new Set(Array.isArray(manifest.capabilities) ? manifest.capabilities : []);
      const registryCaps = new Set(entry.capabilities);
      for (const cap of manifestCaps) {
        if (!registryCaps.has(cap)) {
          throw new Error(
            `Plugin "${entry.id}" manifest requests undeclared capability "${cap}" missing from registry.json`,
          );
        }
      }
      console.log(
        `  ✓ Verified ${entry.id}@${entry.latestVersion} (${buf.length} bytes, SHA-256, manifest, main & styles match)`,
      );
    }
  }

  console.log(
    `Registry validation passed (${data.plugins.length} plugin(s), mode=${offline ? 'offline' : 'online'}).`,
  );
}

main().catch((err) => {
  console.error('Registry validation FAILED:', err.message);
  process.exit(1);
});
