#!/bin/bash
# Safeguard 全量构建脚本
# 构建所有三个子工具

set -e

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
echo "=========================================="
echo "  Safeguard 全量构建"
echo "=========================================="
echo "项目根目录: $PROJECT_ROOT"
echo ""

# 1. 构建 Rust 核心引擎
echo "──────────────────────────────────────────"
echo " [1/3] 构建 safeguard-core (Rust)"
echo "──────────────────────────────────────────"
cd "$PROJECT_ROOT/safeguard-core"
cargo build --release 2>&1 | tail -3
echo "  ✅ Rust 核心引擎构建完成"
echo ""

# 2. 构建 Go 扫描器
echo "──────────────────────────────────────────"
echo " [2/3] 构建 safeguard-scanner (Go)"
echo "──────────────────────────────────────────"
cd "$PROJECT_ROOT/safeguard-scanner"
go build -o safeguard-scanner . 2>&1 | tail -3
echo "  ✅ Go 扫描器构建完成"
echo ""

# 3. 安装 Python 安全助手
echo "──────────────────────────────────────────"
echo " [3/3] 安装 safeguard-scout (Python)"
echo "──────────────────────────────────────────"
cd "$PROJECT_ROOT/safeguard-scout"
pip install -e . 2>&1 | tail -3
echo "  ✅ Python 安全助手安装完成"
echo ""

# 4. 构建前端 (可选)
if [ -d "$PROJECT_ROOT/safeguard-scout/frontend/node_modules" ]; then
    echo "──────────────────────────────────────────"
    echo " [4] 构建前端 UI"
    echo "──────────────────────────────────────────"
    cd "$PROJECT_ROOT/safeguard-scout/frontend"
    npm run build 2>&1 | tail -3
    echo "  ✅ 前端 UI 构建完成"
    echo ""
fi

echo "=========================================="
echo "  Safeguard 构建完成!"
echo "=========================================="
echo ""
echo "查看构建产物:"
echo "  safeguard-core/target/release/safeguard-core"
echo "  safeguard-scanner/safeguard-scanner"
echo "  safeguard-scout (已安装为 Python 包)"
echo ""
echo "运行方式:"
echo "  safeguard-core check <file>"
echo "  safeguard-scanner scan <path>"
echo "  safeguard-scout scan <path>"
echo "  safeguard-scout web"
echo ""