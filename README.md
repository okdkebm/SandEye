# 🔒 Safeguard - 开源文件安全检测工具

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Rust](https://img.shields.io/badge/Rust-1.75+-orange.svg)](https://www.rust-lang.org/)
[![Go](https://img.shields.io/badge/Go-1.22+-blue.svg)](https://go.dev/)
[![Python](https://img.shields.io/badge/Python-3.10+-green.svg)](https://www.python.org/)

> **Safeguard** 是一个开源的压缩包/文件安全检测工具套件，专门针对从 GitHub 等开源网站下载的文件进行安全检测。采用 **Rust + Go + Python** 三语言融合架构，集百家之所长。

## 🚀 快速开始

### 安装

```bash
# 方式一：直接下载二进制（推荐）
# 从 GitHub Releases 下载对应平台的二进制文件

# 方式二：使用 pip 安装 Python 工具
pip install safeguard-scout

# 方式三：从源码构建
git clone https://github.com/safeguard/safeguard.git
cd safeguard
bash scripts/build-all.sh
```

### 基本使用

```bash
# 扫描文件或目录
safeguard-scout scan ./downloaded-file.zip

# 仅使用 Rust 核心引擎（最安全）
safeguard-scout scan --core-only ./suspicious-file.exe

# 仅使用 Go 快速扫描器（适合 CI/CD）
safeguard-scout scan --fast ./large-directory

# 启动 Web UI
safeguard-scout web

# 生成 HTML 报告
safeguard-scout report result.json -o report.html
```

## 🧩 项目结构

```
safeguard/
├── safeguard-core/          # 🦀 Rust 安全分析引擎
│   ├── hash.rs              # 哈希校验 (SHA-256, MD5, BLAKE3)
│   ├── binary.rs            # 二进制文件解析 (PE/ELF/Mach-O)
│   ├── archive.rs           # 归档文件分析 (ZIP/TAR/GZIP)
│   ├── yara_engine.rs       # YARA 规则匹配引擎
│   ├── signature.rs         # 签名验证 (GPG/Authenticode)
│   └── ffi.rs               # PyO3 Python 绑定
│
├── safeguard-scanner/       # 🐹 Go 高性能扫描器
│   ├── cmd/                 # CLI 命令定义
│   ├── pkg/scanner/         # 核心扫描器 (并发/归档分析)
│   ├── pkg/github/          # GitHub API 集成
│   └── pkg/ci/              # CI/CD 集成 (GitHub Actions)
│
├── safeguard-scout/         # 🐍 Python 全能型安全助手
│   ├── cli/                 # 统一 CLI 入口
│   ├── web/                 # FastAPI + React Web UI
│   └── engines/             # 外部引擎集成 (VirusTotal/ClamAV)
│
└── .github/workflows/       # CI/CD 配置
```

## ✨ 功能特性

### 检测能力

| 检测类型 | 说明 | 引擎 |
|---------|------|------|
| 🔑 哈希校验 | SHA-256/SHA-512/MD5/BLAKE3 验证 | Rust |
| 🔍 二进制分析 | PE/ELF/Mach-O 格式解析，检测 RWX 节区、可疑导入 | Rust |
| 📦 归档分析 | ZIP/TAR/GZIP 递归分析，检测路径穿越、zip bomb | Rust + Go |
| 🦠 YARA 规则 | 内置 10+ 类恶意软件规则模式匹配 | Rust |
| 📝 签名验证 | GPG 分离签名、Windows Authenticode 签名 | Rust |
| 🔗 GitHub 集成 | 扫描 Release 产物、仓库文件 | Go |
| 🔄 CI/CD 集成 | GitHub Actions 原生支持，自动注解 | Go |
| 🌐 Web UI | 拖拽上传、URL 扫描、可视化报告 | Python |
| 🖥️ 桌面 GUI | Tauri 桌面应用（开发中） | Rust + Python |
| 🛡️ VirusTotal | 通过 API 查询恶意软件检测结果 | Python |
| 🧹 ClamAV | 本地病毒扫描引擎 | Python |

### 风险等级

| 等级 | 说明 | 操作建议 |
|------|------|---------|
| ✅ 安全 | 所有检测通过 | 可安全使用 |
| ⚠️ 低风险 | 轻微告警（如未签名） | 建议验证来源 |
| 🔶 中风险 | 可疑行为检测 | 建议在沙箱中运行 |
| 🔴 高风险 | 确定恶意或高危风险 | 强烈建议不要使用 |
| ❌ 极危 | 明确恶意软件 | 立即删除并报告 |

## 🔧 技术架构

### 融合架构（ABC 综合方案）

本项目融合了三种架构方案的优势：

- **方案 A（领域分工）**：Rust、Go、Python 三语言独立工具，各司其职
- **方案 B（Rust 全栈）**：Rust 核心引擎通过 PyO3 绑定供 Python 调用，Tauri 桌面壳
- **方案 C（Python 主入口）**：Python 作为统一入口，编排调度 Rust 和 Go 引擎

### 数据流

```
用户下载文件/压缩包
        │
        ▼
┌───────────────────┐
│  safeguard-scout  │  ← Python 统一入口
│  (CLI / Web UI)   │
└───────┬───────────┘
        │
    ┌───┴───┬───────────┐
    ▼       ▼           ▼
┌──────┐ ┌──────┐ ┌──────────┐
│ Rust │ │ Go   │ │ Python   │
│ Core │ │Scan. │ │ Engines  │
└──────┘ └──────┘ └──────────┘
    │       │           │
    └───────┴───────────┘
            │
            ▼
    统一 JSON 扫描结果
```

## 📦 安装方式

### 从源码构建

**前置要求：**
- Rust 1.75+
- Go 1.22+
- Python 3.10+
- Node.js 18+ (Web UI 需要)

```bash
# 完整构建
bash scripts/build-all.sh

# 单独构建 Rust 核心
cd safeguard-core && cargo build --release

# 单独构建 Go 扫描器
cd safeguard-scanner && go build -o safeguard-scanner .

# 安装 Python 包
cd safeguard-scout && pip install -e .
```

### 使用 Docker

```bash
docker pull safeguard/scanner:latest
docker run --rm -v $(pwd):/workspace safeguard/scanner:latest safeguard-scanner ci /workspace
```

## 🤝 贡献指南

欢迎贡献！请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 了解详情。

## 📄 许可

本项目采用 MIT 许可证。

## ⚠️ 免责声明

- Safeguard 提供的是安全检测辅助功能，不能保证 100% 检测所有威胁
- 扫描结果仅供参考，建议结合其他安全工具综合判断
- 使用 VirusTotal 等外部服务时，请注意数据隐私

---

**Made with ❤️ for the open-source community**