# Submitting a Plugin to Looma Registry

1. Publish a GitHub Release in your plugin's repository containing a `.zip` archive with `manifest.json` at the root (or inside a single top-level directory).
2. Compute the SHA-256 checksum of your `.zip` archive:
   ```bash
   sha256sum your.plugin-1.0.0.zip
   ```
3. Fork this repository and add (or update) your entry in `registry.json`.
4. Run the local validator before opening a PR:
   ```bash
   node scripts/validate-registry.mjs
   ```
5. Open a Pull Request. The automated CI check will download the archive, verify SHA-256, inspect ZIP safety, and confirm your `manifest.json` `id`, `version`, and `capabilities` match `registry.json`.

## Rules
- `official` must be `false` for community plugins (only Looma Core repositories may set `official: true`).
- `downloadUrl` and `repository` must use `https://`.
- Archives must be <= 20 MB and <= 500 files, with zero symlinks or path-traversal entries.
- Declare only the minimal `capabilities` your plugin actually uses; undeclared capabilities in `manifest.json` will be rejected by CI and blocked at runtime by Looma.
