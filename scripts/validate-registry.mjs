/**
 * Looma Plugin Registry PR & CI Security Validator (zero third-party dependencies).
 *
 * Verifies:
 * 1. `registry.json` schema v1 structure, unique plugin IDs, SemVer, HTTPS URLs, allowed categories & capabilities.
 * 2. Unless `--offline` is passed: downloads every plugin `.zip`, verifies exact SHA-256 checksum & size,
 *    scans ZIP entries for Zip-Slip / symlinks / CRC-32 corruption, and checks that embedded `manifest.json`
 *    matches the registry entry's `id`, `latestVersion`, and declared `capabilities` (preventing privilege spoofing!).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const MAX_ZIP_BYTES = 20 * 1024 * 1024;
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

function readZipManifestSafely(zipBuf) {
  if (zipBuf.length < 22) throw new Error('ZIP archive too small');
  if (zipBuf.length > MAX_ZIP_BYTES) throw new Error('ZIP exceeds 20 MB limit');

  const minPos = Math.max(0, zipBuf.length - 65557);
  let eocdPos = -1;
  for (let i = zipBuf.length - 22; i >= minPos; i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      eocdPos = i;
      break;
    }
  }
  if (eocdPos < 0) throw new Error('Missing ZIP EOCD signature');

  const entryCount = zipBuf.readUInt16LE(eocdPos + 10);
  const cdOffset = zipBuf.readUInt32LE(eocdPos + 16);
  if (entryCount === 0 || entryCount > 500) {
    throw new Error(`Invalid ZIP entry count: ${entryCount}`);
  }

  let cursor = cdOffset;
  const files = new Map();
  for (let i = 0; i < entryCount; i++) {
    if (zipBuf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error('Corrupted ZIP central directory entry');
    }
    const method = zipBuf.readUInt16LE(cursor + 10);
    const expectedCrc = zipBuf.readUInt32LE(cursor + 16);
    const compSize = zipBuf.readUInt32LE(cursor + 20);
    const nameLen = zipBuf.readUInt16LE(cursor + 28);
    const extraLen = zipBuf.readUInt16LE(cursor + 30);
    const commentLen = zipBuf.readUInt16LE(cursor + 32);
    const extAttrs = zipBuf.readUInt32LE(cursor + 38);
    const lfhOffset = zipBuf.readUInt32LE(cursor + 42);
    const name = zipBuf.subarray(cursor + 46, cursor + 46 + nameLen).toString('utf8');
    cursor += 46 + nameLen + extraLen + commentLen;

    if (((extAttrs >>> 16) & 0o170000) === 0o120000) {
      throw new Error(`Blocked symlink entry in ZIP: ${name}`);
    }
    const norm = name.replace(/\\/g, '/');
    if (norm.startsWith('/') || /^[a-zA-Z]:/.test(norm) || norm.split('/').includes('..')) {
      throw new Error(`Blocked Zip-Slip path: ${name}`);
    }
    if (norm.endsWith('/')) continue;

    if (zipBuf.readUInt32LE(lfhOffset) !== 0x04034b50) {
      throw new Error(`Corrupted local header for ${name}`);
    }
    const lNameLen = zipBuf.readUInt16LE(lfhOffset + 26);
    const lExtraLen = zipBuf.readUInt16LE(lfhOffset + 28);
    const dataStart = lfhOffset + 30 + lNameLen + lExtraLen;
    const comp = zipBuf.subarray(dataStart, dataStart + compSize);
    const data =
      method === 0
        ? Buffer.from(comp)
        : method === 8
          ? zlib.inflateRawSync(comp, { maxOutputLength: MAX_ZIP_BYTES })
          : (() => {
              throw new Error(`Unsupported ZIP method ${method}`);
            })();

    if (crc32(data) !== expectedCrc) {
      throw new Error(`CRC-32 mismatch for ${name}`);
    }
    files.set(norm, data);
  }

  let manifestBuf = files.get('manifest.json');
  if (!manifestBuf) {
    const keys = Array.from(files.keys());
    const firstPrefix = keys[0]?.split('/')[0];
    if (firstPrefix && keys.every((k) => k.startsWith(`${firstPrefix}/`))) {
      manifestBuf = files.get(`${firstPrefix}/manifest.json`);
    }
  }
  if (!manifestBuf) throw new Error('ZIP archive is missing manifest.json');
  return JSON.parse(manifestBuf.toString('utf8'));
}

async function downloadZip(url) {
  const res = await fetch(url, {
    redirect: 'follow',
    signal: AbortSignal.timeout(30_000),
    headers: { 'User-Agent': 'Looma-Registry-Validator/1.0' },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} ${res.statusText} for ${url}`);
  }
  const ab = await res.arrayBuffer();
  if (ab.byteLength > MAX_ZIP_BYTES) {
    throw new Error(`Archive exceeds 20 MB limit (${ab.byteLength} bytes)`);
  }
  return Buffer.from(ab);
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
    if (typeof entry.id !== 'string' || !/^[a-z0-9][a-z0-9._-]{2,63}$/.test(entry.id)) {
      throw new Error(`Invalid plugin id: ${entry.id}`);
    }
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
    for (const urlField of ['repository', 'downloadUrl']) {
      const u = new URL(entry[urlField]);
      if (u.protocol !== 'https:') {
        throw new Error(`Plugin "${entry.id}" ${urlField} must use https://`);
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
      const manifest = readZipManifestSafely(buf);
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
      const manifestCaps = new Set(Array.isArray(manifest.capabilities) ? manifest.capabilities : []);
      const registryCaps = new Set(entry.capabilities);
      for (const cap of manifestCaps) {
        if (!registryCaps.has(cap)) {
          throw new Error(
            `Plugin "${entry.id}" manifest requests undeclared capability "${cap}" missing from registry.json`,
          );
        }
      }
      console.log(`  ✓ Verified ${entry.id}@${entry.latestVersion} (${buf.length} bytes, SHA-256 & manifest match)`);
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
