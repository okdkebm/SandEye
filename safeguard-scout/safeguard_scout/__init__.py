"""
Safeguard Scout - 全能型安全助手

整合 safeguard-core (Rust) 和 safeguard-scanner (Go) 的扫描能力，
提供统一的 CLI 入口、Web UI 和外部安全引擎集成。

用法:
    safeguard-scout scan <path>          # 使用所有引擎扫描
    safeguard-scout scan --core-only     # 仅使用 Rust 引擎
    safeguard-scout scan --fast          # 仅使用 Go 引擎
    safeguard-scout web                  # 启动 Web UI
    safeguard-scout report <result.json> # 生成报告
"""

__version__ = "0.2.0"
__author__ = "Safeguard Team"

from .cli.app import main

# 统一扫描结果模型
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime


class ScanTarget(BaseModel):
    """扫描目标信息"""
    path: str
    size: int = 0
    hash_sha256: str = ""
    original_url: Optional[str] = None


class ScanEntry(BaseModel):
    """单次扫描结果"""
    engine: str
    status: str  # pass, clean, warning, fail, error
    details: dict = {}


class ScanSummary(BaseModel):
    """扫描汇总"""
    total_engines: int = 0
    passed: int = 0
    warnings: int = 0
    failures: int = 0
    errors: int = 0
    overall_risk: str = "safe"


class ScanResult(BaseModel):
    """完整扫描结果"""
    safeguard_version: str = __version__
    scan_timestamp: str = ""
    tool: str = "safeguard-scout"
    target: ScanTarget = ScanTarget(path="")
    scans: List[ScanEntry] = []
    summary: ScanSummary = ScanSummary()
    recommendations: List[str] = []