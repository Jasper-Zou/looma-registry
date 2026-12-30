# Looma Plugin Registry · Cross-AI Guidelines (`AGENTS.md`)

> Static marketplace index repository for [Looma](https://github.com/Jasper-Zou/Looma).
> Central architecture memory & collaboration rules live in `../Looma/AGENTS.md` and `../Looma/docs/memory/MEMORY_MANUAL.md`.

## Repository Rules

1. **Schema Consistency**: `registry.json` uses `schemaVersion: 1` and root ISO-8601 `updatedAt`. Every plugin entry must match `packages/plugin-sdk/src/marketplace.ts` and pass `node scripts/validate-registry.mjs` (online).
2. **Security Validator Red Lines (`scripts/validate-registry.mjs`)**:
   - **Zero third-party dependencies** (Node built-ins only).
   - **Official namespace lock**: `official: true` requires `id.startsWith('official.')` AND both `repository` and `downloadUrl` under `https://github.com/Jasper-Zou/looma-official-plugins`.
   - **Manual per-hop HTTPS + anti-SSRF**: Always use `redirect: 'manual'` (max 5 hops). Gate IPv6 prefix rules behind `host.includes(':')` so public `fc*`/`fd*` domains (e.g. `fdroid.org`, `fcdn.*`) are never falsely blocked, while blocking `[::]`, `[::1]`, `fe80::/10`, `fc00::/7`, ALL `::ffff:*` (including WHATWG `[::ffff:7f00:1]`), `0.0.0.0`, and private/link-local/CGNAT IPv4.
   - **ZIP Safety**: Cumulative 20 MB uncompressed bomb limit, EOCD comment-length check, Zip-Slip / symlink / NUL rejection, macOS `__MACOSX/` & `._*` skip, and strict verification that `manifest.main`, `manifest.styles`, `id`, `version`, `apiVersion`, and `capabilities` match `registry.json`.
3. **Verification**: Always run `node scripts/validate-registry.mjs` online before committing and confirm GitHub Actions `Validate Plugin Registry` passes after pushing.
