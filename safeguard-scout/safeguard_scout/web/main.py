"""
Safeguard Scout 高级 Web UI - FastAPI 后端

提供企业级安全扫描仪表盘，包括：
- 实时扫描仪表盘
- 文件上传/URL 扫描
- 插件管理
- 威胁情报看板
- 扫描历史与趋势分析
"""

import json
import hashlib
import os
import tempfile
import time
import uuid
from pathlib import Path
from typing import Optional
from datetime import datetime, timezone

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(
    title="Safeguard Security Scanner",
    description="Safeguard 安全扫描 Web 仪表盘",
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ====== 内存存储 (生产环境应使用 Redis/DB) ======

scan_history: list[dict] = []
max_history = 100
plugin_manager = None
threat_intel = None


# ====== API 模型 ======

class ScanRequest(BaseModel):
    path: str
    recursive: bool = True


class ScanResult(BaseModel):
    status: str
    message: str
    details: dict = {}


class HashRequest(BaseModel):
    path: str
    algorithm: str = "sha256"


class HashResult(BaseModel):
    algorithm: str
    hash_value: str
    file_path: str


# ====== 稳定性管理 ======

from safeguard_scout.stability import (
    get_stability, health_check, resource_monitor,
    circuit_breaker, run_with_limits,
)


# ====== 初始化引擎 ======

def get_plugin_manager():
    global plugin_manager
    if plugin_manager is None:
        from safeguard_scout.engines.plugin_system import PluginManager
        from safeguard_scout.engines.plugins.builtin_plugins import (
            YaraScannerPlugin, FileTypeAnalyzerPlugin,
            EntropyAnalyzerPlugin, HashLookupPlugin,
        )
        pm = PluginManager()
        for plugin_cls in [YaraScannerPlugin, FileTypeAnalyzerPlugin,
                           EntropyAnalyzerPlugin, HashLookupPlugin]:
            try:
                plugin = plugin_cls()
                if plugin.initialize():
                    pm.register(plugin)
            except Exception:
                pass
        plugin_manager = pm
    return plugin_manager


def get_threat_intel():
    global threat_intel
    if threat_intel is None:
        from safeguard_scout.engines.threat_intel import ThreatIntelManager
        threat_intel = ThreatIntelManager()
    return threat_intel


# ====== API 路由 ======

@app.get("/", response_class=HTMLResponse)
async def index():
    return HTMLResponse(DASHBOARD_HTML)


@app.get("/api/health")
async def health():
    """健康检查"""
    try:
        pm = get_plugin_manager()
        plugins = pm.list_plugins()
        ti = get_threat_intel()
        return {
            "status": "ok",
            "version": "0.2.0",
            "plugins": len(plugins),
            "scan_history": len(scan_history),
            "threat_intel": ti.get_stats(),
            "uptime": time.time() - app.start_time,
        }
    except Exception as e:
        return {"status": "error", "version": "0.2.0", "message": str(e)}


@app.get("/api/dashboard/stats")
async def dashboard_stats():
    """仪表盘统计"""
    pm = get_plugin_manager()
    ti = get_threat_intel()

    # 统计历史扫描
    total_scans = len(scan_history)
    safe_count = sum(1 for s in scan_history if s.get("overall_risk") == "safe")
    warning_count = sum(1 for s in scan_history if s.get("overall_risk") in ("low", "medium"))
    threat_count = sum(1 for s in scan_history if s.get("overall_risk") in ("high", "critical"))

    # 近 24 小时扫描
    day_ago = time.time() - 86400
    recent_scans = [s for s in scan_history if s.get("timestamp", 0) > day_ago]

    # 引擎统计
    engine_stats = {}
    for scan in scan_history:
        for entry in scan.get("scans", []):
            engine = entry.get("engine", "unknown")
            status = entry.get("status", "unknown")
            if engine not in engine_stats:
                engine_stats[engine] = {"pass": 0, "warning": 0, "fail": 0, "total": 0}
            engine_stats[engine]["total"] += 1
            if status in engine_stats[engine]:
                engine_stats[engine][status] += 1

    return {
        "total_scans": total_scans,
        "safe_count": safe_count,
        "warning_count": warning_count,
        "threat_count": threat_count,
        "recent_scans_24h": len(recent_scans),
        "plugins_loaded": len(pm.list_plugins()),
        "threat_intel": ti.get_stats(),
        "engine_stats": engine_stats,
        "risk_distribution": {
            "safe": safe_count,
            "low": sum(1 for s in scan_history if s.get("overall_risk") == "low"),
            "medium": sum(1 for s in scan_history if s.get("overall_risk") == "medium"),
            "high": sum(1 for s in scan_history if s.get("overall_risk") == "high"),
            "critical": sum(1 for s in scan_history if s.get("overall_risk") == "critical"),
        },
    }


@app.get("/api/dashboard/history")
async def scan_history_api(limit: int = Query(20, ge=1, le=100)):
    """获取扫描历史"""
    return list(reversed(scan_history[-limit:]))


@app.get("/api/plugins")
async def list_plugins():
    """列出所有已注册插件"""
    pm = get_plugin_manager()
    return {"plugins": pm.list_plugins()}


@app.post("/api/plugins/{name}/toggle")
async def toggle_plugin(name: str):
    """启用/禁用插件"""
    pm = get_plugin_manager()
    plugin = pm.get_plugin(name)
    if not plugin:
        raise HTTPException(status_code=404, detail=f"插件 '{name}' 不存在")

    if plugin.enabled:
        pm.disable_plugin(name)
    else:
        pm.enable_plugin(name)

    return {"name": name, "enabled": not plugin.enabled}


@app.post("/api/scan/file")
async def scan_file(file: UploadFile = File(...)):
    """上传并扫描文件"""
    scan_id = str(uuid.uuid4())[:8]
    start_time = time.time()

    try:
        content = await file.read()
        sha256_hash = hashlib.sha256(content).hexdigest()

        # 保存到临时文件
        with tempfile.NamedTemporaryFile(delete=False, suffix=f"_{file.filename}") as tmp:
            tmp.write(content)
            tmp_path = tmp.name

        try:
            scan_results = _perform_advanced_scan(tmp_path, file.filename, content)
        finally:
            os.unlink(tmp_path)

        overall_risk = _calculate_overall_risk(scan_results)
        elapsed = time.time() - start_time

        # 记录历史
        record = {
            "id": scan_id,
            "timestamp": time.time(),
            "type": "file",
            "filename": file.filename,
            "size": len(content),
            "sha256": sha256_hash,
            "overall_risk": overall_risk,
            "scans": scan_results,
            "elapsed": round(elapsed, 2),
        }
        scan_history.append(record)
        if len(scan_history) > max_history:
            scan_history.pop(0)

        return JSONResponse({
            "id": scan_id,
            "status": "completed",
            "filename": file.filename,
            "size": len(content),
            "hash_sha256": sha256_hash,
            "scans": scan_results,
            "overall_risk": overall_risk,
            "elapsed": round(elapsed, 2),
        })

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/scan/url")
async def scan_url(url: str = Form(...)):
    """扫描 URL 指向的文件"""
    import httpx
    scan_id = str(uuid.uuid4())[:8]
    start_time = time.time()

    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=60) as client:
            response = await client.get(url)
            response.raise_for_status()
            content = response.content

        filename = url.split("/")[-1] or "downloaded_file"
        sha256_hash = hashlib.sha256(content).hexdigest()

        # 保存到临时文件
        with tempfile.NamedTemporaryFile(delete=False, suffix=f"_{filename}") as tmp:
            tmp.write(content)
            tmp_path = tmp.name

        try:
            scan_results = _perform_advanced_scan(tmp_path, filename, content)
        finally:
            os.unlink(tmp_path)

        overall_risk = _calculate_overall_risk(scan_results)
        elapsed = time.time() - start_time

        # 记录历史
        record = {
            "id": scan_id,
            "timestamp": time.time(),
            "type": "url",
            "filename": filename,
            "source_url": url,
            "size": len(content),
            "sha256": sha256_hash,
            "overall_risk": overall_risk,
            "scans": scan_results,
            "elapsed": round(elapsed, 2),
        }
        scan_history.append(record)
        if len(scan_history) > max_history:
            scan_history.pop(0)

        return JSONResponse({
            "id": scan_id,
            "status": "completed",
            "filename": filename,
            "source_url": url,
            "size": len(content),
            "hash_sha256": sha256_hash,
            "scans": scan_results,
            "overall_risk": overall_risk,
            "elapsed": round(elapsed, 2),
        })

    except httpx.TimeoutException:
        raise HTTPException(status_code=504, detail="下载超时")
    except httpx.HTTPStatusError as e:
        raise HTTPException(status_code=502, detail=f"下载失败: HTTP {e.response.status_code}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/scan/local")
async def scan_local(path: str, recursive: bool = True):
    """扫描本地文件"""
    scan_id = str(uuid.uuid4())[:8]
    start_time = time.time()

    target = Path(path)
    if not target.exists():
        raise HTTPException(status_code=404, detail=f"路径不存在: {path}")

    try:
        if target.is_file():
            data = target.read_bytes()
            sha256_hash = hashlib.sha256(data).hexdigest()
            scan_results = _perform_advanced_scan(str(target), target.name, data)
        else:
            scan_results = []
            sha256_hash = ""
            for p in target.rglob("*") if recursive else target.iterdir():
                if p.is_file():
                    data = p.read_bytes()
                    result = _perform_advanced_scan(str(p), p.name, data)
                    scan_results.extend(result)

        overall_risk = _calculate_overall_risk(scan_results)
        elapsed = time.time() - start_time

        record = {
            "id": scan_id,
            "timestamp": time.time(),
            "type": "local",
            "filename": str(target),
            "size": 0,
            "sha256": sha256_hash,
            "overall_risk": overall_risk,
            "scans": scan_results,
            "elapsed": round(elapsed, 2),
        }
        scan_history.append(record)
        if len(scan_history) > max_history:
            scan_history.pop(0)

        return JSONResponse({
            "id": scan_id,
            "status": "completed",
            "filename": str(target),
            "scans": scan_results,
            "overall_risk": overall_risk,
            "elapsed": round(elapsed, 2),
        })

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/hash")
async def compute_hash(request: HashRequest):
    """计算文件哈希"""
    path = Path(request.path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="文件不存在")

    sha256_hash = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256_hash.update(chunk)

    return HashResult(
        algorithm=request.algorithm,
        hash_value=sha256_hash.hexdigest(),
        file_path=str(path),
    )


@app.get("/api/threat-intel/query")
async def query_threat_intel(value: str, type: str = ""):
    """查询威胁情报"""
    ti = get_threat_intel()
    result = ti.query(value, type)
    return {
        "indicator": result.indicator,
        "found": result.found,
        "threat_score": result.threat_score,
        "severity": result.severity,
        "confidence": result.confidence,
        "sources": result.sources,
        "tags": result.tags[:10],
        "malware_families": result.malware_families[:5],
        "summary": result.summary,
    }


@app.get("/api/threat-intel/stats")
async def threat_intel_stats():
    """威胁情报统计"""
    ti = get_threat_intel()
    return ti.get_stats()


# ====== 稳定性监控 API ======

@app.get("/api/stability/health")
async def stability_health():
    """系统健康检查"""
    try:
        status = health_check()
        return {
            "status": status.status,
            "checks": status.checks,
            "details": status.details,
            "timestamp": time.time(),
        }
    except Exception as e:
        return {"status": "unhealthy", "details": str(e)}


@app.get("/api/stability/resources")
async def stability_resources():
    """资源监控"""
    try:
        monitor = resource_monitor()
        return monitor.get_stats()
    except Exception as e:
        return {"error": str(e)}


@app.get("/api/stability/status")
async def stability_status():
    """系统稳定性状态"""
    sm = get_stability()
    try:
        health = health_check()
        resources = sm.resource_monitor.get_stats()
        return {
            "health": health.status,
            "resources": resources,
            "circuit_breakers": list(sm._circuit_breakers.keys()),
            "uptime": time.time() - app.start_time,
        }
    except Exception as e:
        return {"error": str(e)}


# ====== 高级扫描引擎 ======

def _perform_advanced_scan(file_path: str, filename: str, content: bytes) -> list[dict]:
    """执行高级安全检查 (整合所有引擎)"""
    results = []
    ext = Path(filename).suffix.lower()

    # ---- 1. 插件系统扫描 ----
    try:
        pm = get_plugin_manager()
        plugin_results = pm.scan_with_all(file_path)
        for pr in plugin_results:
            results.append({
                "engine": f"plugin:{pr.plugin_name}",
                "status": pr.status,
                "risk_score": pr.risk_score,
                "risk_level": pr.risk_level,
                "message": f"{pr.plugin_name}: {pr.status}",
                "findings": pr.findings[:5],
                "execution_time": round(pr.execution_time, 3),
            })
    except Exception as e:
        results.append({
            "engine": "plugin_system",
            "status": "error",
            "message": f"插件系统错误: {e}",
        })

    # ---- 2. 威胁情报查询 ----
    try:
        ti = get_threat_intel()
        sha256 = hashlib.sha256(content).hexdigest()
        ti_result = ti.query_hash(sha256)
        if ti_result and ti_result.found:
            results.append({
                "engine": "threat_intel",
                "status": "warning" if ti_result.threat_score > 30 else "pass",
                "risk_score": ti_result.threat_score / 100.0,
                "severity": ti_result.severity,
                "message": f"威胁情报: {ti_result.summary[:100]}",
                "sources": ti_result.sources,
                "malware_families": ti_result.malware_families[:3],
            })
    except Exception as e:
        pass

    # ---- 3. ML 引擎扫描 ----
    try:
        from safeguard_scout.engines.ml_engine import MLEngine
        ml = MLEngine()
        ml_result = ml.scan_bytes(content, filename)
        if ml_result.get("status") == "completed":
            results.append({
                "engine": "ml_heuristic",
                "status": "warning" if ml_result["risk_score"] > 0.3 else "pass",
                "risk_score": ml_result["risk_score"],
                "risk_level": ml_result["risk_level"],
                "confidence": ml_result["confidence"],
                "message": f"ML 引擎: {ml_result['message']}",
                "predictions": ml_result["predictions"][:3],
            })
    except Exception as e:
        results.append({
            "engine": "ml_heuristic",
            "status": "skipped",
            "message": f"ML 引擎不可用: {e}",
        })

    # ---- 4. 基础文件检查 ----
    suspicious_exts = {".exe", ".dll", ".scr", ".msi", ".vbs", ".ps1",
                       ".bat", ".cmd", ".sh", ".jar", ".apk", ".appimage"}
    if ext in suspicious_exts:
        results.append({
            "engine": "file_type_check",
            "status": "warning",
            "risk_score": 0.4,
            "message": f"检测到可执行文件类型: {ext}",
        })

    # ---- 5. 文件大小检查 ----
    size = len(content)
    if size > 100 * 1024 * 1024:
        results.append({
            "engine": "file_size_check",
            "status": "warning",
            "risk_score": 0.2,
            "message": f"文件体积过大: {size / 1024 / 1024:.1f}MB",
        })

    # ---- 6. 内容特征分析 ----
    patterns = _check_suspicious_patterns(content)
    if patterns:
        results.append({
            "engine": "content_analysis",
            "status": "warning",
            "risk_score": min(len(patterns) * 0.15, 0.8),
            "message": f"发现 {len(patterns)} 个可疑特征",
            "patterns": patterns[:5],
        })

    # ---- 7. 双扩展名检测 ----
    if filename.count(".") > 1:
        parts = filename.split(".")
        for i in range(len(parts) - 1):
            if parts[i].lower() in [e.replace(".", "") for e in suspicious_exts]:
                results.append({
                    "engine": "extension_check",
                    "status": "warning",
                    "risk_score": 0.5,
                    "message": f"检测到双扩展名混淆: {filename}",
                })
                break

    # 如果没有发现问题
    if not any(r.get("engine") in ("file_type_check", "file_size_check",
                                    "content_analysis", "extension_check")
               for r in results):
        results.append({
            "engine": "basic_checks",
            "status": "pass",
            "risk_score": 0.0,
            "message": "未发现明显安全问题",
        })

    return results


def _check_suspicious_patterns(content: bytes) -> list[str]:
    """检查内容中的可疑特征"""
    patterns = []
    try:
        text = content.decode("utf-8", errors="ignore").lower()
    except Exception:
        return patterns

    suspicious = [
        ("stratum", "加密货币挖矿协议"),
        ("CreateRemoteThread", "远程线程创建"),
        ("WriteProcessMemory", "进程内存写入"),
        ("VirtualAllocEx", "远程内存分配"),
        ("IsDebuggerPresent", "反调试检测"),
        ("encrypt.*file", "文件加密"),
        ("ransomware", "疑似勒索软件"),
        ("backdoor", "后门程序"),
        ("reverse shell", "反向 Shell"),
        ("keylogger", "键盘记录器"),
        ("GetAsyncKeyState", "键盘钩子检测"),
        ("URLDownloadToFile", "远程文件下载"),
        ("MiniDumpWriteDump", "进程内存转储"),
        ("NtCreateThreadEx", "远程线程创建"),
        ("WinExec", "程序执行"),
        ("ShellExecute", "程序执行"),
    ]

    for keyword, desc in suspicious:
        if keyword in text:
            patterns.append(desc)

    # 检查 IP 地址
    import re
    ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)
    if len(ips) > 3:
        patterns.append(f"发现 {len(ips)} 个 IP 地址引用")

    return patterns


def _calculate_overall_risk(scans: list[dict]) -> str:
    """计算总体风险等级"""
    max_risk = 0.0
    for s in scans:
        risk = s.get("risk_score", 0)
        if isinstance(risk, (int, float)):
            max_risk = max(max_risk, risk)

    if max_risk >= 0.8:
        return "critical"
    elif max_risk >= 0.6:
        return "high"
    elif max_risk >= 0.4:
        return "medium"
    elif max_risk >= 0.2:
        return "low"
    return "safe"


# ====== 启动事件 ======

@app.on_event("startup")
async def startup():
    app.start_time = time.time()
    # 预加载引擎
    try:
        get_plugin_manager()
        get_threat_intel()
    except Exception:
        pass


# ====== 高级仪表盘 HTML ======

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Safeguard 安全仪表盘</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4"></script>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
         background: #0a0a0f; color: #e5e5e5; min-height: 100vh; }
  ::-webkit-scrollbar { width: 6px; }
  ::-webkit-scrollbar-track { background: #14141f; }
  ::-webkit-scrollbar-thumb { background: #2a2a3a; border-radius: 3px; }
  ::-webkit-scrollbar-thumb:hover { background: #3a3a4a; }

  .container { max-width: 1200px; margin: 0 auto; padding: 20px; }
  .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; }
  .header h1 { font-size: 24px; font-weight: 700; }
  .header h1 span { background: linear-gradient(135deg, #6054F1, #22A5F7); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
  .header-right { display: flex; align-items: center; gap: 12px; }
  .status-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: #1DC981; }
  .status-text { font-size: 13px; color: #a1a1aa; }

  .nav { display: flex; gap: 4px; margin-bottom: 24px; background: #14141f; padding: 4px; border-radius: 10px; }
  .nav-item { flex: 1; padding: 10px 16px; text-align: center; border-radius: 8px; cursor: pointer;
              transition: all 0.2s; font-size: 14px; color: #a1a1aa; }
  .nav-item:hover { color: #e5e5e5; background: rgba(255,255,255,0.04); }
  .nav-item.active { background: #6054F1; color: white; font-weight: 500; }

  /* Stats Grid */
  .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin-bottom: 24px; }
  .stat-card { background: #14141f; border-radius: 12px; padding: 20px; border: 1px solid rgba(255,255,255,0.06); }
  .stat-card .label { font-size: 12px; color: #a1a1aa; text-transform: uppercase; letter-spacing: 0.5px; }
  .stat-card .value { font-size: 32px; font-weight: 700; margin-top: 8px; }
  .stat-card .sub { font-size: 12px; color: #a1a1aa; margin-top: 4px; }
  .stat-card .value.safe { color: #1DC981; }
  .stat-card .value.warning { color: #F59E0B; }
  .stat-card .value.danger { color: #E8463A; }
  .stat-card .value.info { color: #6054F1; }

  /* Charts Row */
  .charts-row { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 24px; }
  .chart-card { background: #14141f; border-radius: 12px; padding: 20px; border: 1px solid rgba(255,255,255,0.06); }
  .chart-card h3 { font-size: 14px; color: #a1a1aa; margin-bottom: 16px; }
  .chart-container { position: relative; height: 200px; }

  /* Card */
  .card { background: #14141f; border-radius: 12px; padding: 20px; margin-bottom: 16px; border: 1px solid rgba(255,255,255,0.06); }
  .card h2 { font-size: 16px; margin-bottom: 16px; color: #e5e5e5; }
  .card-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }
  .card-header h2 { margin-bottom: 0; }

  /* Tabs */
  .tab-bar { display: flex; gap: 4px; margin-bottom: 20px; background: #1a1a24; padding: 4px; border-radius: 8px; }
  .tab { flex: 1; padding: 8px 16px; text-align: center; border-radius: 6px; cursor: pointer; transition: all 0.2s; font-size: 14px; color: #a1a1aa; }
  .tab.active { background: #6054F1; color: white; }
  .tab:hover:not(.active) { color: #e5e5e5; }

  /* Upload Area */
  .upload-area { border: 2px dashed rgba(255,255,255,0.1); border-radius: 12px; padding: 40px; text-align: center; cursor: pointer; transition: all 0.3s; }
  .upload-area:hover { border-color: #6054F1; background: rgba(96,84,241,0.05); }
  .upload-area.dragover { border-color: #6054F1; background: rgba(96,84,241,0.1); }
  .upload-icon { font-size: 48px; margin-bottom: 12px; }
  .upload-hint { color: #a1a1aa; font-size: 13px; margin-top: 8px; }

  .btn { display: inline-flex; align-items: center; gap: 6px; padding: 10px 24px; border-radius: 8px; border: none; font-size: 14px; font-weight: 500; cursor: pointer; transition: all 0.2s; }
  .btn-primary { background: #6054F1; color: white; }
  .btn-primary:hover { background: #4B3FE3; }
  .btn-secondary { background: #262626; color: #e5e5e5; border: 1px solid rgba(255,255,255,0.1); }
  .btn-secondary:hover { background: #333; }
  .btn-sm { padding: 6px 12px; font-size: 12px; }
  .btn-danger { background: #E8463A; color: white; }
  .btn-danger:hover { background: #CC3328; }

  .input { width: 100%; padding: 10px 16px; border-radius: 8px; border: 1px solid rgba(255,255,255,0.1); background: #262626; color: #e5e5e5; font-size: 14px; outline: none; }
  .input:focus { border-color: #6054F1; }
  .flex { display: flex; gap: 12px; }
  .flex-1 { flex: 1; }
  .mt-4 { margin-top: 16px; }
  .mb-4 { margin-bottom: 16px; }
  .hidden { display: none; }

  /* Loading */
  .loading { text-align: center; padding: 40px; }
  .spinner { width: 32px; height: 32px; border: 3px solid rgba(255,255,255,0.1); border-top: 3px solid #6054F1; border-radius: 50%; animation: spin 0.8s linear infinite; margin: 0 auto 12px; }
  @keyframes spin { to { transform: rotate(360deg); } }

  /* Result */
  .result-card { background: #1a1a24; border-radius: 12px; padding: 20px; margin-top: 20px; }
  .risk-badge { display: inline-flex; align-items: center; gap: 6px; padding: 4px 16px; border-radius: 20px; font-size: 13px; font-weight: 600; }
  .risk-safe { background: rgba(29,201,129,0.15); color: #1DC981; }
  .risk-low { background: rgba(239,170,23,0.15); color: #EFAA17; }
  .risk-medium { background: rgba(245,158,11,0.15); color: #F59E0B; }
  .risk-high { background: rgba(232,70,58,0.15); color: #E8463A; }
  .risk-critical { background: rgba(220,38,38,0.15); color: #DC2626; }

  .scan-item { display: flex; justify-content: space-between; align-items: center; padding: 10px 0; border-bottom: 1px solid rgba(255,255,255,0.06); }
  .scan-item:last-child { border-bottom: none; }
  .scan-item .engine-info { display: flex; align-items: center; gap: 8px; }
  .scan-item .engine-name { font-size: 14px; }
  .scan-item .engine-time { font-size: 11px; color: #666; }
  .status-icon { font-size: 16px; }
  .status-pass { color: #1DC981; }
  .status-warning { color: #F59E0B; }
  .status-fail { color: #E8463A; }
  .status-skipped { color: #666; }
  .status-infected { color: #E8463A; }
  .status-suspicious { color: #F59E0B; }
  .status-clean { color: #1DC981; }

  /* History table */
  .history-table { width: 100%; border-collapse: collapse; }
  .history-table th { text-align: left; padding: 10px 12px; font-size: 12px; color: #a1a1aa; text-transform: uppercase; letter-spacing: 0.5px; border-bottom: 1px solid rgba(255,255,255,0.06); }
  .history-table td { padding: 10px 12px; font-size: 13px; border-bottom: 1px solid rgba(255,255,255,0.04); }
  .history-table tr:hover { background: rgba(255,255,255,0.02); }

  /* Plugin list */
  .plugin-item { display: flex; justify-content: space-between; align-items: center; padding: 12px 0; border-bottom: 1px solid rgba(255,255,255,0.06); }
  .plugin-item:last-child { border-bottom: none; }
  .plugin-info h4 { font-size: 14px; }
  .plugin-info p { font-size: 12px; color: #a1a1aa; margin-top: 2px; }
  .plugin-badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; background: rgba(96,84,241,0.15); color: #6054F1; }
  .toggle-switch { width: 40px; height: 22px; background: #333; border-radius: 11px; position: relative; cursor: pointer; transition: all 0.2s; }
  .toggle-switch.active { background: #6054F1; }
  .toggle-switch::after { content: ''; position: absolute; top: 2px; left: 2px; width: 18px; height: 18px; border-radius: 50%; background: white; transition: all 0.2s; }
  .toggle-switch.active::after { left: 20px; }

  /* Threat intel */
  .threat-level { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }
  .threat-critical { background: #DC2626; }
  .threat-high { background: #E8463A; }
  .threat-medium { background: #F59E0B; }
  .threat-low { background: #EFAA17; }
  .threat-none { background: #1DC981; }

  /* Responsive */
  @media (max-width: 768px) {
    .charts-row { grid-template-columns: 1fr; }
    .stats-grid { grid-template-columns: 1fr 1fr; }
    .header { flex-direction: column; gap: 12px; }
    .nav { flex-wrap: wrap; }
    .nav-item { flex: auto; }
  }
</style>
</head>
<body>
<div class="container">
  <!-- Header -->
  <div class="header">
    <h1><span>SafeGuard</span> 安全仪表盘</h1>
    <div class="header-right">
      <span class="status-dot" id="healthDot"></span>
      <span class="status-text" id="healthText">系统运行中</span>
      <span class="status-text" id="versionText">v0.2.0</span>
    </div>
  </div>

  <!-- Navigation -->
  <div class="nav" id="mainNav">
    <div class="nav-item active" onclick="switchPage('dashboard')">仪表盘</div>
    <div class="nav-item" onclick="switchPage('scanner')">文件扫描</div>
    <div class="nav-item" onclick="switchPage('plugins')">插件管理</div>
    <div class="nav-item" onclick="switchPage('threats')">威胁情报</div>
    <div class="nav-item" onclick="switchPage('history')">扫描历史</div>
  </div>

  <!-- ====== Dashboard Page ====== -->
  <div id="page-dashboard">
    <div class="stats-grid" id="statsGrid">
      <div class="stat-card"><div class="label">总扫描次数</div><div class="value info" id="statTotal">0</div></div>
      <div class="stat-card"><div class="label">安全文件</div><div class="value safe" id="statSafe">0</div></div>
      <div class="stat-card"><div class="label">可疑文件</div><div class="value warning" id="statWarning">0</div></div>
      <div class="stat-card"><div class="label">威胁文件</div><div class="value danger" id="statThreat">0</div></div>
      <div class="stat-card"><div class="label">已加载插件</div><div class="value info" id="statPlugins">0</div></div>
      <div class="stat-card"><div class="label">24h 扫描</div><div class="value info" id="statRecent">0</div></div>
    </div>

    <div class="charts-row">
      <div class="chart-card">
        <h3>风险分布</h3>
        <div class="chart-container"><canvas id="riskChart"></canvas></div>
      </div>
      <div class="chart-card">
        <h3>引擎检测统计</h3>
        <div class="chart-container"><canvas id="engineChart"></canvas></div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <h2>最近扫描</h2>
        <button class="btn btn-secondary btn-sm" onclick="switchPage('history')">查看全部</button>
      </div>
      <div id="recentScans"><p style="color:#a1a1aa;font-size:13px">暂无扫描记录</p></div>
    </div>
  </div>

  <!-- ====== Scanner Page ====== -->
  <div id="page-scanner" class="hidden">
    <div class="tab-bar">
      <div class="tab active" onclick="switchScannerTab('upload')">上传文件</div>
      <div class="tab" onclick="switchScannerTab('url')">URL 扫描</div>
    </div>

    <div id="scanner-upload">
      <div class="card">
        <div class="upload-area" id="uploadArea" onclick="document.getElementById('fileInput').click()">
          <div class="upload-icon">📁</div>
          <p>点击上传或拖拽文件到此处</p>
          <p class="upload-hint">支持所有文件类型，最大 500MB</p>
        </div>
        <input type="file" id="fileInput" class="hidden" onchange="handleFileUpload(this.files[0])">
      </div>
    </div>

    <div id="scanner-url" class="hidden">
      <div class="card">
        <h2>URL 文件扫描</h2>
        <p style="color:#a1a1aa;font-size:13px;margin-bottom:16px">输入文件下载链接，自动下载并扫描</p>
        <div class="flex">
          <input type="text" class="input flex-1" id="urlInput" placeholder="https://github.com/owner/repo/releases/download/v1.0/file.zip">
          <button class="btn btn-primary" onclick="scanUrl()">扫描</button>
        </div>
      </div>
    </div>

    <!-- Loading -->
    <div id="scanLoading" class="hidden">
      <div class="card">
        <div class="loading">
          <div class="spinner"></div>
          <p>正在扫描文件...</p>
          <p style="color:#a1a1aa;font-size:12px;margin-top:8px">正在执行多引擎深度检测</p>
        </div>
      </div>
    </div>

    <!-- Result -->
    <div id="scanResult" class="hidden"></div>
  </div>

  <!-- ====== Plugins Page ====== -->
  <div id="page-plugins" class="hidden">
    <div class="card">
      <div class="card-header">
        <h2>已注册插件</h2>
        <span style="color:#a1a1aa;font-size:13px" id="pluginCount">0 个插件</span>
      </div>
      <div id="pluginList"><p style="color:#a1a1aa;font-size:13px">加载中...</p></div>
    </div>
  </div>

  <!-- ====== Threat Intelligence Page ====== -->
  <div id="page-threats" class="hidden">
    <div class="card">
      <h2>威胁情报查询</h2>
      <p style="color:#a1a1aa;font-size:13px;margin-bottom:16px">查询 IP、域名、URL、文件哈希的威胁情报</p>
      <div class="flex">
        <input type="text" class="input flex-1" id="threatQuery" placeholder="输入 IP / 域名 / URL / 哈希值...">
        <button class="btn btn-primary" onclick="queryThreatIntel()">查询</button>
      </div>
    </div>

    <div class="stats-grid" id="threatStats">
      <div class="stat-card"><div class="label">本地 IOC 总数</div><div class="value info" id="tiTotal">0</div></div>
      <div class="stat-card"><div class="label">MISP 连接</div><div class="value" id="tiMisp" style="color:#a1a1aa">未配置</div></div>
      <div class="stat-card"><div class="label">OTX 连接</div><div class="value" id="tiOtx" style="color:#a1a1aa">未配置</div></div>
    </div>

    <div id="threatResult" class="hidden"></div>
  </div>

  <!-- ====== History Page ====== -->
  <div id="page-history" class="hidden">
    <div class="card">
      <div class="card-header">
        <h2>扫描历史</h2>
        <span style="color:#a1a1aa;font-size:13px" id="historyCount">最近 0 条记录</span>
      </div>
      <div id="historyContent"><p style="color:#a1a1aa;font-size:13px">暂无扫描记录</p></div>
    </div>
  </div>
</div>

<script>
// ====== Navigation ======
function switchPage(page) {
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  document.querySelectorAll('[id^="page-"]').forEach(p => p.classList.add('hidden'));
  document.querySelector(`.nav-item[onclick*="'${page}'"]`).classList.add('active');
  document.getElementById(`page-${page}`).classList.remove('hidden');
  if (page === 'dashboard') refreshDashboard();
  if (page === 'plugins') loadPlugins();
  if (page === 'history') loadHistory();
  if (page === 'threats') loadThreatStats();
}

function switchScannerTab(tab) {
  document.querySelectorAll('#page-scanner .tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('#page-scanner .tab').forEach(t => {
    if (t.textContent.includes(tab === 'upload' ? '上传' : 'URL')) t.classList.add('active');
  });
  document.getElementById('scanner-upload').classList.toggle('hidden', tab !== 'upload');
  document.getElementById('scanner-url').classList.toggle('hidden', tab !== 'url');
  document.getElementById('scanResult').classList.add('hidden');
}

// ====== Health Check ======
async function checkHealth() {
  try {
    const res = await fetch('/api/health');
    const data = await res.json();
    document.getElementById('healthDot').style.background = data.status === 'ok' ? '#1DC981' : '#E8463A';
    document.getElementById('healthText').textContent = data.status === 'ok' ? '系统运行中' : '系统异常';
    document.getElementById('versionText').textContent = `v${data.version}`;
  } catch (e) {
    document.getElementById('healthDot').style.background = '#E8463A';
    document.getElementById('healthText').textContent = '连接失败';
  }
}

// ====== Dashboard ======
async function refreshDashboard() {
  try {
    const res = await fetch('/api/dashboard/stats');
    const data = await res.json();
    document.getElementById('statTotal').textContent = data.total_scans;
    document.getElementById('statSafe').textContent = data.safe_count;
    document.getElementById('statWarning').textContent = data.warning_count;
    document.getElementById('statThreat').textContent = data.threat_count;
    document.getElementById('statPlugins').textContent = data.plugins_loaded;
    document.getElementById('statRecent').textContent = data.recent_scans_24h;

    // Risk chart
    const rd = data.risk_distribution || {};
    updateRiskChart(rd);
    updateEngineChart(data.engine_stats || {});

    // Recent scans
    const hist = await fetch('/api/dashboard/history?limit=5');
    const histData = await hist.json();
    renderRecentScans(histData);
  } catch (e) {
    console.error('Dashboard error:', e);
  }
}

let riskChart = null;
function updateRiskChart(data) {
  const ctx = document.getElementById('riskChart').getContext('2d');
  if (riskChart) riskChart.destroy();
  riskChart = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: ['安全', '低风险', '中风险', '高风险', '极危'],
      datasets: [{
        data: [data.safe || 0, data.low || 0, data.medium || 0, data.high || 0, data.critical || 0],
        backgroundColor: ['#1DC981', '#EFAA17', '#F59E0B', '#E8463A', '#DC2626'],
        borderWidth: 0,
      }]
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { position: 'bottom', labels: { color: '#a1a1aa', boxWidth: 12, padding: 12 } } }
    }
  });
}

let engineChart = null;
function updateEngineChart(data) {
  const ctx = document.getElementById('engineChart').getContext('2d');
  if (engineChart) engineChart.destroy();
  const engines = Object.keys(data);
  const pass = engines.map(e => data[e].pass || 0);
  const warn = engines.map(e => data[e].warning || 0);
  const fail = engines.map(e => data[e].fail || 0);
  engineChart = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: engines.map(e => e.length > 15 ? e.substring(0, 12) + '...' : e),
      datasets: [
        { label: '通过', data: pass, backgroundColor: '#1DC981', borderRadius: 3 },
        { label: '告警', data: warn, backgroundColor: '#F59E0B', borderRadius: 3 },
        { label: '失败', data: fail, backgroundColor: '#E8463A', borderRadius: 3 },
      ]
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      scales: { x: { ticks: { color: '#a1a1aa', font: { size: 10 } }, grid: { color: 'rgba(255,255,255,0.04)' } },
               y: { beginAtZero: true, ticks: { color: '#a1a1aa', stepSize: 1 }, grid: { color: 'rgba(255,255,255,0.04)' } } },
      plugins: { legend: { position: 'bottom', labels: { color: '#a1a1aa', boxWidth: 12, padding: 12 } } }
    }
  });
}

function renderRecentScans(scans) {
  const el = document.getElementById('recentScans');
  if (!scans || scans.length === 0) {
    el.innerHTML = '<p style="color:#a1a1aa;font-size:13px">暂无扫描记录</p>';
    return;
  }
  el.innerHTML = scans.map(s => {
    const riskCls = `risk-${s.overall_risk || 'safe'}`;
    const icon = s.type === 'file' ? '📄' : s.type === 'url' ? '🔗' : '📁';
    return `<div class="scan-item">
      <div class="engine-info">
        <span>${icon}</span>
        <span class="engine-name">${s.filename || 'N/A'}</span>
      </div>
      <span class="risk-badge ${riskCls}">${(s.overall_risk || 'safe').toUpperCase()}</span>
    </div>`;
  }).join('');
}

// ====== File Scanner ======
async function handleFileUpload(file) {
  if (!file) return;
  showScanLoading();
  const formData = new FormData();
  formData.append('file', file);
  try {
    const res = await fetch('/api/scan/file', { method: 'POST', body: formData });
    const data = await res.json();
    showScanResult(data);
  } catch (e) { showScanError(e.message); }
}

async function scanUrl() {
  const url = document.getElementById('urlInput').value.trim();
  if (!url) return;
  showScanLoading();
  const formData = new FormData();
  formData.append('url', url);
  try {
    const res = await fetch('/api/scan/url', { method: 'POST', body: formData });
    const data = await res.json();
    showScanResult(data);
  } catch (e) { showScanError(e.message); }
}

function showScanLoading() {
  document.getElementById('scanLoading').classList.remove('hidden');
  document.getElementById('scanResult').classList.add('hidden');
}

function showScanResult(data) {
  document.getElementById('scanLoading').classList.add('hidden');
  document.getElementById('scanResult').classList.remove('hidden');

  const risk = data.overall_risk || 'safe';
  const riskCls = `risk-${risk}`;
  const riskName = {safe:'安全', low:'低风险', medium:'中风险', high:'高风险', critical:'极危'}[risk] || '未知';

  let scansHtml = '';
  if (data.scans && data.scans.length > 0) {
    scansHtml = data.scans.map(s => {
      const statusMap = {
        'pass': ['✅', 'status-pass'], 'clean': ['✅', 'status-pass'],
        'warning': ['⚠️', 'status-warning'], 'suspicious': ['⚠️', 'status-warning'],
        'fail': ['❌', 'status-fail'], 'infected': ['❌', 'status-fail'],
        'error': ['💥', 'status-fail'], 'skipped': ['⏭️', 'status-skipped'],
      };
      const [icon, cls] = statusMap[s.status] || ['❓', ''];
      const time = s.execution_time ? `<span class="engine-time">${s.execution_time}s</span>` : '';
      const riskScore = s.risk_score != null ? `<span class="engine-time">风险: ${(s.risk_score * 100).toFixed(0)}%</span>` : '';
      return `<div class="scan-item">
        <div class="engine-info">
          <span class="${cls}">${icon}</span>
          <span class="engine-name">${s.engine}</span>
          ${time}
        </div>
        <div style="display:flex;align-items:center;gap:8px">
          ${riskScore}
          <span>${s.message || ''}</span>
        </div>
      </div>`;
    }).join('');
  } else {
    scansHtml = '<div class="scan-item"><span>未执行扫描</span></div>';
  }

  document.getElementById('scanResult').innerHTML = `
    <div class="result-card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px">
        <div>
          <h2 style="font-size:18px">扫描结果</h2>
          <p style="color:#a1a1aa;font-size:12px;margin-top:4px">${data.elapsed ? `耗时 ${data.elapsed}s` : ''}</p>
        </div>
        <span class="risk-badge ${riskCls}">${riskName}</span>
      </div>
      <div style="font-size:13px;color:#a1a1aa;margin-bottom:16px;word-break:break-all">
        文件: ${data.filename || 'N/A'} | 大小: ${formatSize(data.size || 0)} | SHA256: ${(data.hash_sha256 || '').substring(0, 16)}...
      </div>
      ${scansHtml}
    </div>
  `;
}

function showScanError(msg) {
  document.getElementById('scanLoading').classList.add('hidden');
  document.getElementById('scanResult').classList.remove('hidden');
  document.getElementById('scanResult').innerHTML = '<div class="card" style="text-align:center;padding:40px;color:#E8463A">❌ ' + msg + '</div>';
}

// ====== Plugins ======
async function loadPlugins() {
  try {
    const res = await fetch('/api/plugins');
    const data = await res.json();
    const plugins = data.plugins || [];
    document.getElementById('pluginCount').textContent = `${plugins.length} 个插件`;

    if (plugins.length === 0) {
      document.getElementById('pluginList').innerHTML = '<p style="color:#a1a1aa;font-size:13px">暂无已注册插件</p>';
      return;
    }

    document.getElementById('pluginList').innerHTML = plugins.map(p => `
      <div class="plugin-item">
        <div class="plugin-info">
          <h4>${p.name} <span class="plugin-badge">v${p.version}</span> <span class="plugin-badge" style="background:rgba(255,255,255,0.06);color:#a1a1aa">${p.type}</span></h4>
          <p>扫描: ${p.total_scans} | 错误: ${p.total_errors} | 运行时间: ${formatUptime(p.uptime)}</p>
        </div>
        <div class="toggle-switch ${p.enabled ? 'active' : ''}" onclick="togglePlugin('${p.name}')"></div>
      </div>
    `).join('');
  } catch (e) {
    document.getElementById('pluginList').innerHTML = '<p style="color:#E8463A">加载失败: ' + e.message + '</p>';
  }
}

async function togglePlugin(name) {
  try {
    await fetch(`/api/plugins/${encodeURIComponent(name)}/toggle`, { method: 'POST' });
    loadPlugins();
  } catch (e) {
    console.error('Toggle plugin error:', e);
  }
}

// ====== Threat Intelligence ======
async function loadThreatStats() {
  try {
    const res = await fetch('/api/threat-intel/stats');
    const data = await res.json();
    const local = data.local_db || {};
    document.getElementById('tiTotal').textContent = local.total_iocs || 0;
    const sources = data.sources || {};
    const mispEl = document.getElementById('tiMisp');
    const otxEl = document.getElementById('tiOtx');
    mispEl.textContent = sources.misp ? '已连接' : '未配置';
    mispEl.style.color = sources.misp ? '#1DC981' : '#a1a1aa';
    otxEl.textContent = sources.otx ? '已连接' : '未配置';
    otxEl.style.color = sources.otx ? '#1DC981' : '#a1a1aa';
  } catch (e) {
    console.error('Threat stats error:', e);
  }
}

async function queryThreatIntel() {
  const value = document.getElementById('threatQuery').value.trim();
  if (!value) return;
  try {
    const res = await fetch(`/api/threat-intel/query?value=${encodeURIComponent(value)}`);
    const data = await res.json();
    const el = document.getElementById('threatResult');
    el.classList.remove('hidden');

    const severityCls = `threat-${data.severity || 'none'}`;
    const severityName = {critical:'极危', high:'高危', medium:'中危', low:'低危', unknown:'未知', none:'安全'}[data.severity] || '未知';

    el.innerHTML = `<div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px">
        <div>
          <h2>威胁情报查询结果</h2>
          <p style="color:#a1a1aa;font-size:12px;margin-top:4px;word-break:break-all">${data.indicator}</p>
        </div>
        <div style="text-align:right">
          <span class="threat-level ${severityCls}"></span>
          <span style="font-size:14px;font-weight:600">${severityName}</span>
          <div style="font-size:12px;color:#a1a1aa;margin-top:4px">评分: ${data.threat_score}/100</div>
        </div>
      </div>
      ${data.found ? `
        <div style="font-size:13px;color:#a1a1aa;margin-bottom:12px">${data.summary || ''}</div>
        ${data.sources && data.sources.length ? `<div style="font-size:12px;color:#666;margin-bottom:8px">来源: ${data.sources.join(', ')}</div>` : ''}
        ${data.malware_families && data.malware_families.length ? `<div style="font-size:12px;color:#666;margin-bottom:8px">恶意软件家族: ${data.malware_families.join(', ')}</div>` : ''}
        ${data.tags && data.tags.length ? `<div style="font-size:12px;color:#666">标签: ${data.tags.join(', ')}</div>` : ''}
      ` : `<p style="color:#a1a1aa;font-size:13px">${data.summary || '未找到威胁情报'}</p>`}
    </div>`;
  } catch (e) {
    document.getElementById('threatResult').classList.remove('hidden');
    document.getElementById('threatResult').innerHTML = `<div class="card" style="color:#E8463A">查询失败: ${e.message}</div>`;
  }
}

// ====== History ======
async function loadHistory() {
  try {
    const res = await fetch('/api/dashboard/history?limit=50');
    const data = await res.json();
    document.getElementById('historyCount').textContent = `最近 ${data.length} 条记录`;
    const el = document.getElementById('historyContent');
    if (!data || data.length === 0) {
      el.innerHTML = '<p style="color:#a1a1aa;font-size:13px">暂无扫描记录</p>';
      return;
    }
    el.innerHTML = `<table class="history-table">
      <tr><th>时间</th><th>类型</th><th>文件</th><th>风险</th><th>耗时</th></tr>
      ${data.map(s => {
        const time = new Date((s.timestamp || 0) * 1000).toLocaleString('zh-CN');
        const typeIcon = s.type === 'file' ? '📄' : s.type === 'url' ? '🔗' : '📁';
        const riskCls = `risk-${s.overall_risk || 'safe'}`;
        return `<tr>
          <td style="font-size:12px;color:#a1a1aa">${time}</td>
          <td>${typeIcon}</td>
          <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${s.filename || 'N/A'}</td>
          <td><span class="risk-badge ${riskCls}" style="font-size:11px">${(s.overall_risk || 'safe').toUpperCase()}</span></td>
          <td style="color:#a1a1aa">${s.elapsed ? s.elapsed + 's' : '-'}</td>
        </tr>`;
      }).join('')}
    </table>`;
  } catch (e) {
    document.getElementById('historyContent').innerHTML = '<p style="color:#E8463A">加载失败</p>';
  }
}

// ====== Utils ======
function formatSize(bytes) {
  if (bytes < 1024) return bytes + 'B';
  if (bytes < 1048576) return (bytes/1024).toFixed(1) + 'KB';
  return (bytes/1048576).toFixed(1) + 'MB';
}

function formatUptime(seconds) {
  if (!seconds) return '0s';
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  if (h > 0) return h + 'h ' + m + 'm';
  if (m > 0) return m + 'm ' + s + 's';
  return s + 's';
}

// ====== Drag & Drop ======
const area = document.getElementById('uploadArea');
if (area) {
  area.addEventListener('dragover', e => { e.preventDefault(); area.classList.add('dragover'); });
  area.addEventListener('dragleave', e => { area.classList.remove('dragover'); });
  area.addEventListener('drop', e => {
    e.preventDefault();
    area.classList.remove('dragover');
    if (e.dataTransfer.files.length > 0) handleFileUpload(e.dataTransfer.files[0]);
  });
}

// ====== Init ======
checkHealth();
setInterval(checkHealth, 30000);
refreshDashboard();
</script>
</body>
</html>"""

# 确保 app 有 start_time 属性
app.start_time = time.time()