"""Safeguard 安全检测引擎模块

提供多层次安全检测能力:
  - ML 引擎: 基于特征的机器学习检测
  - 插件系统: 动态加载第三方检测引擎
  - 威胁情报: MISP/OTX 等威胁情报集成
  - 外部引擎: VirusTotal/ClamAV 集成
"""

from .virus_total import VirusTotalScanner
from .clamav import ClamAVScanner
from .ml_engine import MLEngine, FeatureExtractor, HeuristicClassifier
from .plugin_system import PluginManager, BasePlugin, PluginMetadata, PluginResult, PluginType
from .threat_intel import (
    ThreatIntelManager, ThreatIntelResult, IOCIndicator,
    IOCExtractor, MISPIntegration, OTXIntegration, LocalThreatDB,
)

__all__ = [
    "VirusTotalScanner", "ClamAVScanner",
    "MLEngine", "FeatureExtractor", "HeuristicClassifier",
    "PluginManager", "BasePlugin", "PluginMetadata", "PluginResult", "PluginType",
    "ThreatIntelManager", "ThreatIntelResult", "IOCIndicator",
    "IOCExtractor", "MISPIntegration", "OTXIntegration", "LocalThreatDB",
]