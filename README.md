# Looma Plugin Registry

Official static plugin index for the [Looma](https://github.com/Jasper-Zou/Looma) desktop Markdown editor marketplace (`official.marketplace`).

> [Looma](https://github.com/Jasper-Zou/Looma) 官方插件市场静态索引仓库。Looma 客户端默认通过 jsDelivr CDN（自动回退 GitHub Raw）拉取 `registry.json`，并严格校验每个插件压缩包的 SHA-256 与声明权限。

## Endpoints

- **jsDelivr CDN (Primary / 国内加速优先)**:
  `https://cdn.jsdelivr.net/gh/Jasper-Zou/looma-registry@main/registry.json`
- **GitHub Raw (Automatic Fallback)**:
  `https://raw.githubusercontent.com/Jasper-Zou/looma-registry/main/registry.json`

## Submitting a Community Plugin

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the exact checklist. Every pull request is automatically verified by GitHub Actions (`validate-registry.yml`), which downloads your release `.zip`, recomputes SHA-256, checks ZIP safety (no Zip-Slip / symlinks), and verifies that `manifest.json` matches your `registry.json` entry.

## License

MIT
