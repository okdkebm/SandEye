# Safeguard 安全检测工具 — 设计文档

## 1. 概述

Safeguard 是一个开源的压缩包/文件安全检测工具套件，针对从 GitHub 等开源网站下载的文件进行安全检测。项目采用"三语言融合架构"，结合 Rust、Go、Python 三种语言各自优势。

### 核心目标
- 检测从 GitHub Release / 开源网站下载的压缩包和文件中的安全威胁
- 覆盖恶意软件、文件篡改、敏感信息泄露等多种安全检测场景
- 提供 CLI / Web UI / 桌面 GUI 多种交互方式
- 支持 CI/CD 流水线集成（GitHub Action）

## 2. 架构设计

### 2.1 融合架构（ABC 综合方案）

```
┌─────────────────────────────────────────────────────────────────┐
│                     Safeguard Security Suite                      │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│  ┌─────────────────────┐  ┌────────────────┐  ┌──────────────┐  │
│  │  safeguard-core      │  │ safeguard-     │  │ safeguard-   │  │
│  │  (Rust)              │  │ scanner (Go)   │  │ scout (Py)   │  │
│  │  ────────────        │  │ ────────────   │  │ ───────────  │  │
│  │  哈希校验引擎         │  │ 大规模并发扫描   │  │ 统一 CLI 入口 │  │
│  │  二进制文件解析(PE/ELF│  │ GitHub API 扫描  │  │ Web UI 界面  │  │
│  │  YARA 规则匹配        │  │ 归档递归分析     │  │ 桌面 GUI     │  │
│  │  GPG 签名验证         │  │ CI/CD 集成      │  │ 外部引擎集成  │  │
│  │  PyO3 FFI 绑定        │  │                 │  │ 报告生成     │  │
│  └──────────┬──────────┘  └───────┬────────┘  └──────┬───────┘  │
│             │                     │                   │          │
│             └─────────────────────┼───────────────────┘          │
│                                   │                              │
│                    ┌──────────────┴──────────────┐               │
│                    │    统一数据格式 (JSON)         │               │
│                    │  safeguard-scan-result.json   │               │
│                    └─────────────────────────────┘               │
│                                                                   │
│  ┌──────────────────────────────────────────────────────────┐    │
│  │                CI/CD 集成                                  │    │
│  │  ┌─────────────────────┐  ┌──────────────────────────┐   │    │
│  │  │  GitHub Action      │  │  Pre-commit Hook         │   │    │
│  │  └─────────────────────┘  └──────────────────────────┘   │    │
│  └──────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────┘
```

### 2.2 设计原则

- **独立部署**：三个工具各自独立，可单独安装使用
- **数据互通**：通过标准 JSON/NDJSON 格式交换扫描结果
- **渐进集成**：Python 工具作为统一入口（方案 C），可调用 Rust（PyO3）和 Go（子进程）
- **性能优先**：Rust 处理底层安全敏感操作，Go 处理高并发扫描
- **安全默认**：每个工具默认启用最严格的安全检测策略

## 3. 组件详细设计

### 3.1 safeguard-core (Rust)

**定位**：底层安全分析引擎，是最核心的安全基础设施。

**功能模块**：

| 模块 | 功能 | 说明 |
|------|------|------|
| hash | 哈希校验 | SHA-256/512, MD5, BLAKE3 校验 |
| binary | 二进制解析 | PE (Windows), ELF (Linux), Mach-O (macOS) 解析 |
| archive | 归档分析 | ZIP, TAR, GZ, BZ2, 7Z, RAR 格式解析 |
| yara | YARA 规则匹配 | 集成 YARA 规则引擎，检测已知恶意软件模式 |
| signature | 签名验证 | GPG 签名验证、代码签名证书检查 |
| ffi | FFI 绑定 | 通过 PyO3 将核心功能暴露给 Python 调用 |

**CLI 接口**：
```bash
safeguard-core check <file>          # 检测单个文件
safeguard-core hash <file>           # 计算哈希值
safeguard-core verify <file> --sig <sig>  # 验证签名
safeguard-core yara <rule> <target>  # YARA 规则扫描
```

**依赖**：
- `sha2`, `md-5`, `blake3` — 哈希计算
- `goblin` — 二进制解析
- `zip`, `tar`, `flate2` — 归档处理
- `yara-rust` — YARA 引擎
- `pyo3` — Python 绑定
- `clap` — CLI 参数解析

### 3.2 safeguard-scanner (Go)

**定位**：高性能并发扫描器，适合大规模文件扫描和 CI/CD 环境。

**功能模块**：

| 模块 | 功能 | 说明 |
|------|------|------|
| scanner | 核心扫描器 | 并发文件扫描、目录遍历、归档递归分析 |
| github | GitHub 集成 | 扫描 GitHub Release 产物、仓库文件 |
| ci | CI/CD 集成 | GitHub Action、pre-commit hook 集成 |
| report | 报告生成 | 输出扫描结果 JSON/NDJSON |

**CLI 接口**：
```bash
safeguard-scanner scan <path>                    # 扫描路径
safeguard-scanner scan github <owner/repo>       # 扫描 GitHub 仓库
safeguard-scanner scan github-release <url>      # 扫描 GitHub Release
safeguard-scanner ci --format github-actions      # CI 模式输出
```

**依赖**：
- `cobra` — CLI 框架
- `go-github` — GitHub API 客户端
- `mapstructure` — 配置解析
- 标准库 `archive/zip`, `compress/gzip`, `tar` — 归档处理

### 3.3 safeguard-scout (Python)

**定位**：全能型安全助手，提供统一入口和丰富的交互界面。

**功能模块**：

| 模块 | 功能 | 说明 |
|------|------|------|
| cli | 统一 CLI | 整合三个工具的 CLI 入口，调用 Rust 原生库和 Go 子进程 |
| web | Web UI | FastAPI 后端 + React 前端，交互式安全扫描 |
| engines | 外部引擎集成 | VirusTotal API、ClamAV 本地扫描、自定义扫描器 |
| report | 报告生成 | HTML/JSON/PDF 格式报告 |
| rules | 规则管理 | 敏感信息检测规则（API Key、Token、密码等） |

**CLI 接口**：
```bash
safeguard-scout scan <path>                    # 使用所有引擎扫描
safeguard-scout scan --core-only <path>        # 仅使用 Rust 引擎
safeguard-scout scan --fast <path>             # 仅使用 Go 引擎
safeguard-scout web                            # 启动 Web UI
safeguard-scout desktop                        # 启动桌面 GUI
safeguard-scout report <result.json>           # 生成报告
```

**Python 依赖**：
- `typer` — CLI 框架
- `fastapi`, `uvicorn` — Web 后端
- `rich` — 终端美化输出
- `httpx` — HTTP 客户端 (VirusTotal API)
- `jinja2`, `weasyprint` — 报告生成
- `nicegui` — 桌面 GUI

## 4. 数据格式

### 4.1 统一扫描结果格式

```json
{
  "safeguard_version": "0.1.0",
  "scan_timestamp": "2026-08-29T12:00:00Z",
  "tool": "safeguard-core | safeguard-scanner | safeguard-scout",
  "target": {
    "path": "/path/to/file.zip",
    "original_url": "https://github.com/owner/repo/releases/download/v1.0.0/file.zip",
    "size": 1048576,
    "hash_sha256": "abc123..."
  },
  "scans": [
    {
      "engine": "hash_verification",
      "status": "pass",
      "details": {
        "expected_hash": "abc123...",
        "computed_hash": "abc123...",
        "match": true
      }
    }
  ],
  "summary": {
    "total_engines": 5,
    "passed": 4,
    "warnings": 1,
    "failures": 0,
    "overall_risk": "low"
  },
  "recommendations": []
}
```

### 4.2 风险等级

| 等级 | 说明 | 建议操作 |
|------|------|---------|
| safe | 所有检测通过 | 可安全使用 |
| low | 轻微告警（如未签名） | 建议验证来源 |
| medium | 可疑行为检测 | 建议在沙箱中运行 |
| high | 确定恶意或高危风险 | 强烈建议不要使用 |
| critical | 明确恶意软件 | 立即删除并报告 |

## 5. 项目结构

```
safeguard/
├── docs/specs/
├── safeguard-core/          # Rust 项目
│   ├── Cargo.toml
│   └── src/
├── safeguard-scanner/       # Go 项目
│   ├── go.mod
│   ├── main.go
│   └── pkg/
├── safeguard-scout/         # Python 项目
│   ├── pyproject.toml
│   ├── safeguard_scout/
│   └── frontend/
├── .github/workflows/
└── README.md
```

## 6. 安全考虑

- **沙箱执行**：归档文件提取在临时沙箱目录中进行，防止路径穿越攻击
- **资源限制**：扫描器对 CPU 和内存使用有限制，防止 zip bomb 等 DoS 攻击
- **隐私保护**：扫描结果默认不上传任何第三方服务，仅在用户明确授权时调用 VirusTotal API
- **最小权限**：CI/CD 集成使用最小权限原则，仅需要读取仓库内容的权限

## 7. 开发路线图

| 阶段 | 内容 | 预计范围 |
|------|------|---------|
| Phase 1 | safeguard-core 核心功能 + CLI | Rust 基础模块 |
| Phase 2 | safeguard-scanner 扫描器 + CI/CD | Go 工具 |
| Phase 3 | safeguard-scout Python 入口 + Web UI | Python + React |
| Phase 4 | 桌面 GUI + 完整测试 | Tauri + 集成测试 |
| Phase 5 | 发布 v1.0.0 + 文档完善 | 文档 + CI/CD |