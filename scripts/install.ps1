# Safeguard Windows 安装脚本
# PowerShell 安装脚本

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  Safeguard 安全检测工具 - Windows 安装" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host ""

$ProjectRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)

# 检查 Python
try {
    $pythonVersion = python --version 2>&1
    Write-Host "✅ Python: $pythonVersion"
} catch {
    Write-Host "❌ 未找到 Python，请安装 Python 3.10+" -ForegroundColor Red
    exit 1
}

# 检查 Go
try {
    $goVersion = go version 2>&1
    Write-Host "✅ Go: $goVersion"
} catch {
    Write-Host "⚠️ 未找到 Go，Go 扫描器将不可用" -ForegroundColor Yellow
}

# 检查 Rust
try {
    $rustVersion = rustc --version 2>&1
    Write-Host "✅ Rust: $rustVersion"
} catch {
    Write-Host "⚠️ 未找到 Rust，Rust 核心引擎将不可用" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "──────────────────────────────────────────" -ForegroundColor DarkGray
Write-Host " 安装 safeguard-scout (Python 安全助手)" -ForegroundColor Green
Write-Host "──────────────────────────────────────────" -ForegroundColor DarkGray

$ScoutDir = Join-Path $ProjectRoot "safeguard-scout"
if (Test-Path $ScoutDir) {
    pip install -e $ScoutDir
    if ($LASTEXITCODE -eq 0) {
        Write-Host "✅ safeguard-scout 安装完成" -ForegroundColor Green
    } else {
        Write-Host "❌ 安装失败" -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "❌ 未找到 safeguard-scout 目录" -ForegroundColor Red
}

Write-Host ""
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  安装完成!" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "使用方法:" -ForegroundColor White
Write-Host "  safeguard-scout scan <path>     - 扫描文件/目录" -ForegroundColor Gray
Write-Host "  safeguard-scout web              - 启动 Web UI" -ForegroundColor Gray
Write-Host "  safeguard-scout --help           - 查看帮助" -ForegroundColor Gray
Write-Host ""

# 验证安装
try {
    $version = safeguard-scout version 2>&1
    Write-Host "✅ 验证: $version" -ForegroundColor Green
} catch {
    Write-Host "⚠️ 请确保 Python Scripts 目录在 PATH 中" -ForegroundColor Yellow
}