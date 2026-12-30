**English** | [简体中文](#安全策略与公开审计)

# Security Policy

`sig_engine` is an open-source, offline C++20 PE signature & structural contract verification library (GPL-3.0) used by the Clausewitz Performance Accelerator plugins (`EU4-Perf-Accelerator`, `HOI4-Perf-Accelerator`, `Stellaris-Perf-Accelerator`).

- **Zero Network & Zero Telemetry**: Pure local binary analysis and contract-hash verification with no networking, credential access, or telemetry code.
- **Public Verification**: Built and tested automatically via GitHub Actions on every commit, and scanned via GitHub CodeQL and PE static import gates in downstream plugin repositories.
- **Reporting Security Issues**: Please open a [GitHub Security Advisory](https://github.com/nsYW/sig_engine/security/advisories/new) or [GitHub Issue](https://github.com/nsYW/sig_engine/issues).

---

# 安全策略与公开审计

`sig_engine` 是面向 Clausewitz 性能加速插件系列（EU4 / HOI4 / Stellaris）的 100% 开源、纯离线 C++20 零 RVA 特征解析与体哈希防崩契约库（GPL-3.0）。

- **零联网、零遥测**：仅执行本地只读 PE 结构与契约哈希校验，不包含任何联网、凭证读取或遥测代码。
- **公开审计与自动测试**：每次提交均由 GitHub Actions 自动构建测试，并在下游三大游戏仓库中接受 CodeQL 与 PE 静态导入表门禁全量扫描。
- **报告安全问题**：欢迎通过 [GitHub Security Advisory](https://github.com/nsYW/sig_engine/security/advisories/new) 或 [GitHub Issue](https://github.com/nsYW/sig_engine/issues) 反馈。
