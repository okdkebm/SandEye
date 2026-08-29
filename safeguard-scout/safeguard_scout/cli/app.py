"""
Safeguard Scout CLI 主入口

通过 typer 提供命令行接口，整合三种扫描引擎：
1. Rust 核心引擎 (safeguard-core) - 通过 PyO3 调用或子进程
2. Go 扫描器 (safeguard-scanner) - 通过子进程调用
3. Python 内置引擎 - 直接调用
"""

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn

from safeguard_scout import ScanResult, ScanTarget, ScanEntry, ScanSummary

app = typer.Typer(
    name="safeguard-scout",
    help="Safeguard 全能型安全助手 - 文件安全检测工具",
    add_completion=False,
)
console = Console()


@app.command()
def scan(
    path: str = typer.Argument(..., help="要扫描的文件或目录路径"),
    core_only: bool = typer.Option(False, "--core-only", help="仅使用 Rust 核心引擎"),
    fast: bool = typer.Option(False, "--fast", help="仅使用 Go 快速扫描器"),
    json_output: bool = typer.Option(False, "--json", "-j", help="输出 JSON 格式"),
    recursive: bool = typer.Option(True, "--recursive/--no-recursive", help="递归扫描目录"),
):
    """扫描文件或目录的安全性"""
    scan_path = Path(path)

    if not scan_path.exists():
        console.print(f"[red]错误: 路径不存在: {path}[/red]")
        raise typer.Exit(1)

    result = ScanResult(
        scan_timestamp=datetime.now(timezone.utc).isoformat(),
        target=ScanTarget(path=str(scan_path.absolute())),
    )

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        # 1. Python 内置引擎 (基础检查)
        if not core_only:
            progress.add_task(description="[cyan]Python 引擎扫描中...", total=None)
            python_result = _scan_python(scan_path, recursive)
            result.scans.extend(python_result)

        # 2. Rust 核心引擎
        if not fast:
            progress.add_task(description="[green]Rust 核心引擎扫描中...", total=None)
            rust_result = _scan_rust_core(scan_path)
            result.scans.extend(rust_result)

        # 3. Go 快速扫描器
        if not core_only:
            progress.add_task(description="[yellow]Go 扫描器扫描中...", total=None)
            go_result = _scan_go_scanner(scan_path)
            result.scans.extend(go_result)

    # 汇总结果
    result.summary.total_engines = len(result.scans)
    for entry in result.scans:
        if entry.status in ("pass", "clean"):
            result.summary.passed += 1
        elif entry.status == "warning":
            result.summary.warnings += 1
        elif entry.status == "fail":
            result.summary.failures += 1
        elif entry.status == "error":
            result.summary.errors += 1

    # 计算风险等级
    if result.summary.failures > 0:
        result.summary.overall_risk = "high" if result.summary.failures > 1 else "medium"
    elif result.summary.warnings > 2:
        result.summary.overall_risk = "medium"
    elif result.summary.warnings > 0:
        result.summary.overall_risk = "low"
    else:
        result.summary.overall_risk = "safe"

    # 生成建议
    if result.summary.overall_risk in ("medium", "high"):
        result.recommendations.append("建议在沙箱环境中运行该文件")
    result.recommendations.append("建议验证文件来源和数字签名")

    if json_output:
        console.print(json.dumps(result.model_dump(), indent=2, ensure_ascii=False))
    else:
        _print_result(result)


@app.command()
def web(
    host: str = typer.Option("127.0.0.1", "--host", "-h", help="监听地址"),
    port: int = typer.Option(8000, "--port", "-p", help="监听端口"),
    reload: bool = typer.Option(False, "--reload", help="热重载模式"),
):
    """启动 Web UI 界面"""
    console.print("[green]启动 Safeguard Web UI...[/green]")
    console.print(f"[blue]访问地址: http://{host}:{port}[/blue]")

    import uvicorn
    from safeguard_scout.web.main import app as web_app

    uvicorn.run(web_app, host=host, port=port, reload=reload)


@app.command()
def report(
    result_file: str = typer.Argument(..., help="扫描结果 JSON 文件路径"),
    output: str = typer.Option("report.html", "--output", "-o", help="输出报告路径"),
    fmt: str = typer.Option("html", "--format", "-f", help="报告格式 (html, json)"),
):
    """生成安全扫描报告"""
    with open(result_file) as f:
        data = json.load(f)

    if fmt == "json":
        with open(output, "w") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        console.print(f"[green]JSON 报告已生成: {output}[/green]")
    else:
        _generate_html_report(data, output)
        console.print(f"[green]HTML 报告已生成: {output}[/green]")


@app.command()
def version():
    """显示版本信息"""
    from safeguard_scout import __version__
    console.print(f"Safeguard Scout v{__version__}")


def _scan_python(path: Path, recursive: bool) -> list[ScanEntry]:
    """Python 内置引擎扫描"""
    entries = []
    results = []

    if path.is_file():
        results.append(_check_file_python(path))
    elif path.is_dir() and recursive:
        for p in path.rglob("*"):
            if p.is_file():
                results.append(_check_file_python(p))

    suspicious = [r for r in results if r.get("suspicious")]
    entries.append(ScanEntry(
        engine="python_builtin",
        status="warning" if suspicious else "pass",
        details={
            "files_scanned": len(results),
            "suspicious_files": len(suspicious),
            "suspicious_details": suspicious[:10],
        },
    ))
    return entries


def _check_file_python(path: Path) -> dict:
    """Python 基础文件检查"""
    result = {"path": str(path), "suspicious": False, "reasons": []}

    try:
        size = path.stat().st_size
        ext = path.suffix.lower()

        # 检查可疑扩展名
        suspicious_exts = {".exe", ".dll", ".scr", ".msi", ".vbs", ".ps1",
                          ".bat", ".cmd", ".sh", ".jar", ".apk"}
        if ext in suspicious_exts:
            result["suspicious"] = True
            result["reasons"].append(f"可执行文件类型: {ext}")

        # 检查超大文件
        if size > 100 * 1024 * 1024:
            result["suspicious"] = True
            result["reasons"].append(f"文件体积过大: {size / 1024 / 1024:.1f}MB")

        # 检查双扩展名（隐藏真实类型）
        if path.stem and "." in path.stem:
            hidden_ext = path.stem.split(".")[-1].lower()
            if hidden_ext in suspicious_exts:
                result["suspicious"] = True
                result["reasons"].append(f"双扩展名可疑: .{hidden_ext}")

    except (OSError, PermissionError) as e:
        result["suspicious"] = True
        result["reasons"].append(f"无法访问: {e}")

    return result


def _scan_rust_core(path: Path) -> list[ScanEntry]:
    """调用 Rust 核心引擎扫描"""
    entries = []

    # 尝试通过 PyO3 调用 Rust 原生库
    try:
        import safeguard_core  # 编译后的 Rust 原生模块
        result_json = safeguard_core.py_scan_file(str(path))
        result = json.loads(result_json)
        entries.append(ScanEntry(
            engine="rust_core_pyo3",
            status=result.get("summary", {}).get("overall_risk", "safe"),
            details=result,
        ))
        return entries
    except ImportError:
        pass

    # 回退：通过子进程调用 safeguard-core CLI
    try:
        proc = subprocess.run(
            ["safeguard-core", "check", str(path), "--json"],
            capture_output=True, text=True, timeout=30,
        )
        if proc.returncode == 0:
            result = json.loads(proc.stdout)
            entries.append(ScanEntry(
                engine="rust_core_cli",
                status=result.get("summary", {}).get("overall_risk", "safe"),
                details=result,
            ))
        else:
            entries.append(ScanEntry(
                engine="rust_core_cli",
                status="error",
                details={"error": proc.stderr},
            ))
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        entries.append(ScanEntry(
            engine="rust_core_cli",
            status="error",
            details={"error": f"Rust 核心引擎不可用: {e}"},
        ))

    return entries


def _scan_go_scanner(path: Path) -> list[ScanEntry]:
    """调用 Go 扫描器扫描"""
    entries = []

    try:
        proc = subprocess.run(
            ["safeguard-scanner", "scan", str(path), "--json"],
            capture_output=True, text=True, timeout=60,
        )
        if proc.returncode == 0:
            result = json.loads(proc.stdout)
            entries.append(ScanEntry(
                engine="go_scanner_cli",
                status=result.get("summary", {}).get("overall_risk", "safe"),
                details=result,
            ))
        else:
            entries.append(ScanEntry(
                engine="go_scanner_cli",
                status="error",
                details={"error": proc.stderr},
            ))
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        entries.append(ScanEntry(
            engine="go_scanner_cli",
            status="error",
            details={"error": f"Go 扫描器不可用: {e}"},
        ))

    return entries


def _print_result(result: ScanResult):
    """打印扫描结果到终端"""
    risk_styles = {
        "safe": "[green]安全 ✅[/green]",
        "low": "[yellow]低风险 ⚠️[/yellow]",
        "medium": "[orange1]中风险 🔶[/orange1]",
        "high": "[red]高风险 🔴[/red]",
        "critical": "[bold red]极危 ❌[/bold red]",
    }

    console.print("\n[bold blue]════════════════════════════════════════════[/bold blue]")
    console.print("[bold blue]          Safeguard 安全扫描报告[/bold blue]")
    console.print("[bold blue]════════════════════════════════════════════[/bold blue]\n")

    table = Table(show_header=False, box=None)
    table.add_column("Key", style="bold white")
    table.add_column("Value")
    table.add_row("扫描目标", result.target.path)
    table.add_row("扫描时间", result.scan_timestamp)
    table.add_row("引擎版本", f"v{result.safeguard_version}")
    console.print(table)

    console.print("\n[bold]扫描引擎结果:[/bold]")
    for entry in result.scans:
        status_icon = {"pass": "✅ 通过", "clean": "✅ 干净",
                      "warning": "⚠️ 告警", "fail": "❌ 失败",
                      "error": "💥 错误"}
        icon = status_icon.get(entry.status, "❓ 未知")
        console.print(f"  {entry.engine:<30} {icon}")

    console.print(f"\n[dim]──────────────────────────────────────────[/dim]")
    console.print(
        f"  通过: {result.summary.passed}  "
        f"[yellow]告警: {result.summary.warnings}[/yellow]  "
        f"[red]失败: {result.summary.failures}[/red]  "
        f"[red]错误: {result.summary.errors}[/red]"
    )
    console.print(
        f"  总体风险等级: {risk_styles.get(result.summary.overall_risk, '未知')}"
    )

    if result.recommendations:
        console.print("\n[bold]建议:[/bold]")
        for rec in result.recommendations:
            console.print(f"  • {rec}")

    console.print()


def _generate_html_report(data: dict, output_path: str):
    """生成 HTML 格式报告"""
    risk_colors = {"safe": "#1DC981", "low": "#EFAA17",
                   "medium": "#F59E0B", "high": "#E8463A",
                   "critical": "#DC2626"}

    html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Safeguard 安全扫描报告</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
         max-width: 900px; margin: 0 auto; padding: 20px; background: #f5f5f5; color: #333; }}
  .header {{ background: linear-gradient(135deg, #4B3FE3, #6F6FFF);
            color: white; padding: 30px; border-radius: 12px; margin-bottom: 20px; }}
  .risk-badge {{ display: inline-block; padding: 4px 16px; border-radius: 20px;
                font-weight: bold; color: white; }}
  .card {{ background: white; border-radius: 12px; padding: 20px; margin-bottom: 16px;
           box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
  .summary {{ display: flex; gap: 20px; margin: 20px 0; }}
  .stat {{ text-align: center; flex: 1; padding: 16px; border-radius: 8px; background: #f8f8f8; }}
  .stat-value {{ font-size: 28px; font-weight: bold; }}
  .stat-label {{ font-size: 12px; color: #666; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ padding: 8px 12px; text-align: left; border-bottom: 1px solid #eee; }}
  th {{ background: #f8f8f8; font-weight: 600; }}
  .pass {{ color: #1DC981; }} .warning {{ color: #EFAA17; }} .fail {{ color: #E8463A; }}
</style>
</head>
<body>
<div class="header">
  <h1>Safeguard 安全扫描报告</h1>
  <p>扫描目标: {data.get('target', {}).get('path', 'N/A')}</p>
  <p>扫描时间: {data.get('scan_timestamp', 'N/A')}</p>
  <span class="risk-badge" style="background: {risk_colors.get(data.get('summary', {}).get('overall_risk', 'safe'), '#1DC981')}">
    风险等级: {data.get('summary', {}).get('overall_risk', 'safe').upper()}
  </span>
</div>

<div class="card">
  <h2>扫描汇总</h2>
  <div class="summary">
    <div class="stat"><div class="stat-value" style="color: #1DC981">{data.get('summary', {}).get('passed', 0)}</div><div class="stat-label">通过</div></div>
    <div class="stat"><div class="stat-value" style="color: #EFAA17">{data.get('summary', {}).get('warnings', 0)}</div><div class="stat-label">告警</div></div>
    <div class="stat"><div class="stat-value" style="color: #E8463A">{data.get('summary', {}).get('failures', 0)}</div><div class="stat-label">失败</div></div>
    <div class="stat"><div class="stat-value" style="color: #E8463A">{data.get('summary', {}).get('errors', 0)}</div><div class="stat-label">错误</div></div>
  </div>
</div>

<div class="card">
  <h2>检测引擎详情</h2>
  <table>
    <tr><th>引擎</th><th>状态</th></tr>
    {"".join(f'<tr><td>{s.get("engine", "N/A")}</td><td class="{s.get("status", "pass")}">{s.get("status", "N/A")}</td></tr>' for s in data.get('scans', []))}
  </table>
</div>

<div class="card">
  <h2>建议</h2>
  <ul>
    {"".join(f'<li>{rec}</li>' for rec in data.get('recommendations', ['无']))}
  </ul>
</div>

<p style="text-align: center; color: #999; font-size: 12px;">
  Generated by Safeguard v{data.get('safeguard_version', 'N/A')}
</p>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)


def main():
    """CLI 入口点"""
    app()