<p align="center">
  <img src="docs/images/safeguard_cover.jpg" alt="Safeguard Banner" width="100%">
</p>

<h1 align="center">SandEye - 全能型开源安全扫描平台</h1>

<p align="center">
  <strong>Rust + Go + Python 三语言融合架构 · 对标 360 防御系统核心能力</strong>
</p>

<p align="center">
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-1.75+-orange.svg" alt="Rust"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.22+-blue.svg" alt="Go"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.10+-green.svg" alt="Python"></a>
</p>

---

## 目录

- [项目简介](#项目简介)
- [核心能力矩阵](#核心能力矩阵)
- [快速开始](#快速开始)
- [项目结构](#项目结构)
- [技术架构](#技术架构)
- [检测引擎详解](#检测引擎详解)
- [安装方式](#安装方式)
- [后续升级路线](#后续升级路线)
- [许可证](#许可证)

---

## 项目简介

**SandEye** 是一个开源的压缩包/文件安全检测工具套件，专门针对从 GitHub 等开源网站下载的文件进行安全检测。采用 **Rust + Go + Python** 三语言融合架构，检测能力向 **360 防御系统**看齐。

### 核心设计理念

| 维度 | 说明 |
|------|------|
| **三语言融合** | Rust 核心引擎 + Go 网络扫描器 + Python 智能编排 |
| **多层次检测** | 静态分析 → 熵检测 → 启发式 → 指纹库 → ML 引擎 → 威胁情报 |
| **插件化扩展** | 动态加载第三方检测引擎，开放平台生态 |
| **全平台支持** | CLI / Web 仪表盘 / 桌面 GUI (Tauri) |

---

## 核心能力矩阵

| 检测能力 | SandEye 模块 | 对标 360 功能 |
|----------|-------------|--------------|
| 🧬 **熵分析** | `entropy.rs` | 加壳/加密检测引擎 |
| 🔍 **启发式行为检测** | `heuristics.rs` | 行为启发式分析 |
| 🧠 **ML 机器学习引擎** | `ml_engine.py` | QVM 人工智能引擎 |
| 📋 **指纹库与信誉系统** | `fingerprint.rs` | 云查杀特征库 |
| ⚙️ **高级 PE 分析** | `pe_extra.rs` | 高级文件结构分析 |
| 🌐 **URL/域名信誉检测** | `reputation.go` | 网址云检测 |
| 👁️ **文件系统监控** | `monitor.go` | 实时防护 |
| 📦 **沙箱环境检测** | `sandbox.go` | 沙箱检测 |
| 🔗 **GitHub Release 扫描** | `github_scanner.go` | 下载保护 |
| 🧩 **插件系统** | `plugin_system.py` | 开放平台 |
| 📡 **威胁情报中心** | `threat_intel.py` | 安全大脑 |

---

## 快速开始

```bash
# 扫描文件或目录
safeguard-scout scan ./downloaded-file.zip

# 深度扫描（启用所有引擎）
safeguard-scout scan --deep ./suspicious-file.exe

# 启动 Web 仪表盘
safeguard-scout web

# 仅扫描特定引擎
safeguard-scout scan --engine ml,heuristic,pe ./file.exe

# 生成 HTML 报告
safeguard-scout report result.json -o report.html
```

---

## 项目结构

```
safeguard/
├── safeguard-core/              # 🦀 Rust 核心安全引擎
│   └── src/
│       ├── main.rs              # CLI 入口
│       ├── lib.rs               # 核心库 + 深度扫描编排
│       ├── hash.rs              # 哈希校验 (SHA-256/MD5/BLAKE3)
│       ├── binary.rs            # 二进制文件解析 (PE/ELF/Mach-O)
│       ├── archive.rs           # 归档文件分析 (ZIP/TAR/GZIP)
│       ├── yara_engine.rs       # YARA 规则匹配引擎
│       ├── signature.rs         # 签名验证 (GPG/Authenticode)
│       ├── entropy.rs           # ✅ 熵分析与加壳/加密检测
│       ├── heuristics.rs        # ✅ 启发式行为检测引擎
│       ├── fingerprint.rs       # ✅ 文件指纹库与信誉数据库
│       ├── pe_extra.rs          # ✅ 高级 PE 分析 (Rich Header/TLS)
│       ├── config.rs            # ✅ 统一配置系统 (YAML + 环境变量)
│       ├── types.rs             # 类型定义
│       ├── error.rs             # 错误处理
│       └── ffi.rs               # PyO3 Python 绑定
│
├── safeguard-scanner/           # 🐹 Go 网络与监控扫描器
│   ├── cmd/
│   │   └── root.go              # CLI 根命令
│   ├── main.go                  # 入口
│   └── pkg/
│       ├── scanner/             # 核心扫描器
│       ├── github/              # GitHub API 集成
│       ├── reputation/          # ✅ URL/域名/IP 信誉检测
│       ├── monitor/             # ✅ 文件系统实时监控
│       ├── sandbox/             # ✅ 沙箱/虚拟化环境检测
│       └── github_scanner/      # ✅ GitHub Release 扫描
│
├── safeguard-scout/             # 🐍 Python 智能引擎与编排层
│   └── safeguard_scout/
│       ├── cli/
│       │   └── app.py           # 统一 CLI 入口
│       ├── web/
│       │   └── main.py          # ✅ FastAPI Web 仪表盘
│       ├── engines/
│       │   ├── virus_total.py   # VirusTotal API 集成
│       │   ├── clamav.py        # ClamAV 本地扫描
│       │   ├── ml_engine.py     # ✅ ML 机器学习引擎
│       │   ├── plugin_system.py # ✅ 插件系统框架
│       │   ├── threat_intel.py  # ✅ 威胁情报中心
│       │   └── plugins/
│       │       └── builtin_plugins.py # ✅ 内置插件
│       ├── stability.py         # ✅ 稳定性保障模块
│       └── __init__.py
│
├── docs/
│   └── images/
│       └── safeguard_cover.jpg  # ✅ 项目封面图
│
├── scripts/
│   ├── build-all.sh             # 全量构建脚本
│   └── install.ps1              # Windows 安装脚本
│
└── .github/workflows/           # CI/CD 配置
```

> ✅ 标记为本次升级新增模块

---

## 技术架构

### 三语言融合设计

```
用户下载文件/压缩包
        │
        ▼
┌───────────────────────────────┐
│   safeguard-scout (Python)    │  ← 统一入口 + 智能编排
│   CLI / Web 仪表盘 / 插件系统  │
│   威胁情报 / ML 引擎 / 稳定性  │
└───────┬───────────────────────┘
        │
    ┌───┴──────┬──────────┬──────────┐
    ▼          ▼          ▼          ▼
┌────────┐ ┌────────┐ ┌────────┐ ┌──────────┐
│ Rust   │ │ Go     │ │ Python │ │ 外部引擎  │
│ 核心引擎 │ │ 网络扫描 │ │ ML/插件 │ │VT/ClamAV│
│ 熵分析  │ │ 信誉检测 │ │ 威胁情报 │ │ 沙箱检测  │
│ 启发式  │ │ 文件监控 │ │ Web UI │ │ 社区情报  │
│ PE分析  │ │GitHub扫 │ │ 稳定性  │ │          │
│ 指纹库  │ │ 描     │ │        │ │          │
└────────┘ └────────┘ └────────┘ └──────────┘
    │          │          │          │
    └──────────┴──────────┴──────────┘
                    │
                    ▼
        统一 JSON/NDJSON 扫描结果
```

### 检测流程

```
文件输入
    │
    ├─ 1️⃣ 哈希校验 (SHA-256/MD5/BLAKE3)
    ├─ 2️⃣ 文件类型识别 (PE/ELF/Mach-O/ZIP/...)
    ├─ 3️⃣ 熵分析 (检测加壳/加密)
    ├─ 4️⃣ 启发式行为检测 (10+ 行为类别)
    ├─ 5️⃣ 指纹库查询 (本地/内置黑名单)
    ├─ 6️⃣ 高级 PE 分析 (Rich Header/TLS/证书)
    ├─ 7️⃣ YARA 规则匹配 (10+ 规则类别)
    ├─ 8️⃣ ML 引擎分析 (特征提取 + 分类)
    ├─ 9️⃣ 插件系统 (动态加载第三方引擎)
    └─ 🔟 威胁情报 (MISP/OTX/IOC 匹配)
            │
            ▼
      风险评级: safe · low · medium · high · critical
```

---

## 检测引擎详解

### 1. 熵分析引擎 (`entropy.rs`)
- 全局香农熵计算 (0.0 ~ 8.0)
- 分块熵分析 (256 字节/块)
- 加壳/加密特征检测
- 常见加壳工具识别 (UPX/VMProtect/Themida 等)

### 2. 启发式行为检测 (`heuristics.rs`)
- 10 大行为类别检测
- 持久化机制 (注册表/启动项/服务)
- 防御规避 (调试器检测/沙箱检测)
- 网络通信 (C2 域名/IP)
- 信息窃取 (密码/凭证/浏览器数据)
- 破坏行为 (文件删除/磁盘擦除)
- 提权检测 (UAC 绕过/令牌窃取)

### 3. 指纹库与信誉系统 (`fingerprint.rs`)
- 本地 SQLite 指纹数据库
- 内置恶意软件哈希黑名单
- 信誉等级: verified → trusted → unknown → suspicious → malicious
- 恶意软件家族分类

### 4. 高级 PE 分析 (`pe_extra.rs`)
- PE32/PE32+ 类型识别
- Rich Header 解析 (编译器指纹)
- 节区详细分析 (熵/特征/标志)
- 导入表深度分析 (API 解析/混淆检测)
- TLS 回调检测 (常用于恶意代码)
- 数字证书验证
- 异常检测 (可疑特征/标志)

### 5. ML 机器学习引擎 (`ml_engine.py`)
- 特征提取器 (50+ 文件特征)
- 加权启发式分类器
- 特征贡献度分析
- 自适应阈值评分

### 6. 插件系统 (`plugin_system.py`)
- 动态加载第三方检测引擎
- 标准插件接口 (BasePlugin)
- 插件生命周期管理
- 内置插件: YARA 扫描/文件类型分析/熵分析/哈希查询

### 7. 威胁情报中心 (`threat_intel.py`)
- MISP 威胁情报平台集成
- AlienVault OTX 集成
- 本地 IOC 数据库 (YAML + JSON)
- IOC 提取器 (URL/域名/IP/哈希)
- 信誉评分系统

---

## 安装方式

### 前置要求
- Rust 1.75+
- Go 1.22+
- Python 3.10+
- Node.js 18+ (Web UI 需要)

### 从源码构建

```bash
# 完整构建
git clone https://github.com/okdkebm/SandEye.git
cd SandEye
bash scripts/build-all.sh

# 单独构建 Rust 核心
cd safeguard-core && cargo build --release

# 单独构建 Go 扫描器
cd safeguard-scanner && go build -o safeguard-scanner .

# 安装 Python 包
cd safeguard-scout && pip install -e .
```

### pip 安装

```bash
pip install safeguard-scout
```

### Windows 安装

```powershell
.\scripts\install.ps1
```

---

## 后续升级路线

SandEye 将持续进化，保持开源，向顶级防御系统看齐：

| 阶段 | 升级方向 | 目标 |
|------|---------|------|
| **v0.3.0** | 深度学习模型 | 引入神经网络检测引擎 |
| **v0.4.0** | 动态沙箱执行 | 在隔离环境中运行可疑文件 |
| **v0.5.0** | 内存扫描 | 检测无文件攻击 (fileless) |
| **v0.6.0** | Rootkit 检测 | 内核级恶意软件检测 |
| **v0.7.0** | 威胁情报扩展 | STIX/TAXII 协议对接 |
| **v0.8.0** | 分布式扫描集群 | 大规模并行检测 |
| **v0.9.0** | 企业级功能 | RBAC/审计日志/SIEM 集成 |
| **v1.0.0** | 桌面客户端 | Tauri 桌面 GUI + 系统托盘防护 |

---

## 许可证

本项目采用 MIT 许可证。

---

<p align="center">
  <strong>Made with ❤️ for the open-source community</strong><br>
  <sub>持续进化，永不止步 · 欢迎 Star、Fork、PR</sub>
</p>