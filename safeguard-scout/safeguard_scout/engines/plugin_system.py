"""
插件系统框架

支持第三方检测引擎的动态加载、生命周期管理和标准化结果输出。
对标 360 的开放平台插件体系。

插件类型:
  - scanner: 文件扫描插件
  - analyzer: 深度分析插件
  - reporter: 报告生成插件
  - collector: 情报收集插件
"""

import abc
import enum
import importlib
import importlib.util
import inspect
import json
import logging
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Callable

logger = logging.getLogger(__name__)


# ======================== 插件元数据 ========================

class PluginType(enum.Enum):
    """插件类型"""
    SCANNER = "scanner"       # 文件扫描插件
    ANALYZER = "analyzer"     # 深度分析插件
    REPORTER = "reporter"     # 报告生成插件
    COLLECTOR = "collector"   # 情报收集插件


@dataclass
class PluginMetadata:
    """插件元数据"""
    name: str
    version: str
    author: str = ""
    description: str = ""
    plugin_type: PluginType = PluginType.SCANNER
    dependencies: list[str] = field(default_factory=list)
    min_engine_version: str = "0.1.0"
    homepage: str = ""
    license: str = "MIT"


@dataclass
class PluginResult:
    """插件扫描结果"""
    plugin_name: str
    plugin_version: str
    status: str  # clean, infected, suspicious, error, skipped
    risk_score: float = 0.0  # 0.0 - 1.0
    risk_level: str = "safe"  # safe, low, medium, high, critical
    details: dict = field(default_factory=dict)
    findings: list[dict] = field(default_factory=list)
    error_message: str = ""
    execution_time: float = 0.0


# ======================== 插件基类 ========================

class BasePlugin(abc.ABC):
    """插件基类 - 所有插件必须继承此类"""

    def __init__(self, config: Optional[dict] = None):
        self.config = config or {}
        self.enabled = True
        self._load_time = time.time()
        self._total_scans = 0
        self._total_errors = 0

    @property
    @abc.abstractmethod
    def metadata(self) -> PluginMetadata:
        """插件元数据"""
        ...

    def initialize(self) -> bool:
        """初始化插件 (可选重载)"""
        return True

    def shutdown(self):
        """关闭插件，释放资源 (可选重载)"""
        pass

    def is_available(self) -> bool:
        """检查插件是否可用"""
        return self.enabled

    @abc.abstractmethod
    def scan(self, target: Any, **kwargs) -> PluginResult:
        """执行扫描"""
        ...

    def get_config(self, key: str, default: Any = None) -> Any:
        """获取配置项"""
        return self.config.get(key, default)

    def get_stats(self) -> dict:
        """获取插件统计"""
        return {
            "name": self.metadata.name,
            "version": self.metadata.version,
            "type": self.metadata.plugin_type.value,
            "enabled": self.enabled,
            "total_scans": self._total_scans,
            "total_errors": self._total_errors,
            "uptime": time.time() - self._load_time,
        }


# ======================== 插件管理器 ========================

class PluginManager:
    """插件管理器 - 负责插件的加载、注册、生命周期管理"""

    PLUGIN_DIRS = [
        "plugins",                                # 内置插件目录
        os.path.expanduser("~/.safeguard/plugins"),  # 用户插件目录
        os.path.expanduser("~/.config/safeguard/plugins"),
    ]

    def __init__(self, extra_plugin_dirs: Optional[list[str]] = None):
        self._plugins: dict[str, BasePlugin] = {}
        self._plugin_dirs = list(self.PLUGIN_DIRS)
        if extra_plugin_dirs:
            self._plugin_dirs.extend(extra_plugin_dirs)
        self._lock = threading.RLock()
        self._scan_hooks: list[Callable] = []
        self._event_hooks: dict[str, list[Callable]] = {}

    # ---- 插件注册 ----

    def register(self, plugin: BasePlugin) -> bool:
        """注册单个插件实例"""
        name = plugin.metadata.name
        with self._lock:
            if name in self._plugins:
                logger.warning(f"插件 '{name}' 已存在，跳过注册")
                return False

            if not plugin.initialize():
                logger.error(f"插件 '{name}' 初始化失败")
                return False

            self._plugins[name] = plugin
            logger.info(f"插件 '{name}' v{plugin.metadata.version} 注册成功")
            return True

    def unregister(self, name: str) -> bool:
        """注销插件"""
        with self._lock:
            plugin = self._plugins.pop(name, None)
            if plugin:
                plugin.shutdown()
                logger.info(f"插件 '{name}' 已注销")
                return True
            return False

    # ---- 批量发现与加载 ----

    def discover_plugins(self) -> list[PluginMetadata]:
        """发现所有可用插件 (扫描目录但不加载)"""
        discovered = []
        for plugin_dir in self._plugin_dirs:
            if not os.path.isdir(plugin_dir):
                continue
            for item in os.listdir(plugin_dir):
                plugin_path = os.path.join(plugin_dir, item)
                if os.path.isdir(plugin_path):
                    manifest = self._load_manifest(plugin_path)
                    if manifest:
                        discovered.append(manifest)
                elif item.endswith(".py") and not item.startswith("_"):
                    manifest = self._load_manifest_from_file(plugin_path)
                    if manifest:
                        discovered.append(manifest)
        return discovered

    def load_all(self) -> int:
        """加载所有发现的插件"""
        count = 0
        for plugin_dir in self._plugin_dirs:
            if not os.path.isdir(plugin_dir):
                continue
            count += self._load_from_directory(plugin_dir)
        return count

    def load_plugin(self, plugin_path: str) -> Optional[BasePlugin]:
        """从指定路径加载单个插件"""
        plugin_path = os.path.abspath(plugin_path)

        if os.path.isdir(plugin_path):
            return self._load_plugin_from_dir(plugin_path)
        elif plugin_path.endswith(".py"):
            return self._load_plugin_from_file(plugin_path)
        return None

    # ---- 插件查询 ----

    def get_plugin(self, name: str) -> Optional[BasePlugin]:
        """获取插件实例"""
        with self._lock:
            return self._plugins.get(name)

    def get_plugins_by_type(self, plugin_type: PluginType) -> list[BasePlugin]:
        """按类型获取插件"""
        with self._lock:
            return [p for p in self._plugins.values()
                    if p.metadata.plugin_type == plugin_type]

    def list_plugins(self) -> list[dict]:
        """列出所有已注册插件"""
        with self._lock:
            return [p.get_stats() for p in self._plugins.values()]

    def get_enabled_plugins(self) -> list[BasePlugin]:
        """获取所有已启用的插件"""
        with self._lock:
            return [p for p in self._plugins.values() if p.enabled]

    def enable_plugin(self, name: str) -> bool:
        """启用插件"""
        with self._lock:
            plugin = self._plugins.get(name)
            if plugin:
                plugin.enabled = True
                return True
            return False

    def disable_plugin(self, name: str) -> bool:
        """禁用插件"""
        with self._lock:
            plugin = self._plugins.get(name)
            if plugin:
                plugin.enabled = False
                return True
            return False

    # ---- 扫描执行 ----

    def scan_with_all(self, target: Any, **kwargs) -> list[PluginResult]:
        """使用所有启用的扫描插件执行扫描"""
        results = []
        scanners = self.get_plugins_by_type(PluginType.SCANNER)
        for plugin in scanners:
            if not plugin.enabled:
                continue
            try:
                start = time.time()
                result = plugin.scan(target, **kwargs)
                result.execution_time = time.time() - start
                results.append(result)
            except Exception as e:
                results.append(PluginResult(
                    plugin_name=plugin.metadata.name,
                    plugin_version=plugin.metadata.version,
                    status="error",
                    error_message=str(e),
                ))
        return results

    def scan_with(self, plugin_name: str, target: Any, **kwargs) -> Optional[PluginResult]:
        """使用指定插件扫描"""
        plugin = self.get_plugin(plugin_name)
        if not plugin or not plugin.enabled:
            return None
        try:
            start = time.time()
            result = plugin.scan(target, **kwargs)
            result.execution_time = time.time() - start
            return result
        except Exception as e:
            return PluginResult(
                plugin_name=plugin_name,
                plugin_version="",
                status="error",
                error_message=str(e),
            )

    # ---- 钩子系统 ----

    def add_scan_hook(self, hook: Callable):
        """添加扫描前/后钩子"""
        self._scan_hooks.append(hook)

    def add_event_hook(self, event: str, hook: Callable):
        """添加事件钩子"""
        if event not in self._event_hooks:
            self._event_hooks[event] = []
        self._event_hooks[event].append(hook)

    # ---- 内部方法 ----

    def _load_from_directory(self, directory: str) -> int:
        """从目录加载所有插件"""
        count = 0
        for item in os.listdir(directory):
            item_path = os.path.join(directory, item)
            if os.path.isdir(item_path):
                plugin = self._load_plugin_from_dir(item_path)
            elif item.endswith(".py") and not item.startswith("_"):
                plugin = self._load_plugin_from_file(item_path)
            else:
                continue

            if plugin and self.register(plugin):
                count += 1
        return count

    def _load_plugin_from_dir(self, dir_path: str) -> Optional[BasePlugin]:
        """从目录加载插件"""
        # 查找插件主文件
        main_file = None
        for name in ["main.py", "plugin.py", f"{os.path.basename(dir_path)}.py"]:
            candidate = os.path.join(dir_path, name)
            if os.path.isfile(candidate):
                main_file = candidate
                break

        if not main_file:
            return None

        return self._load_plugin_from_file(main_file)

    def _load_plugin_from_file(self, file_path: str) -> Optional[BasePlugin]:
        """从 Python 文件加载插件"""
        try:
            module_name = f"safeguard_plugin_{os.path.basename(file_path).replace('.py', '')}"
            spec = importlib.util.spec_from_file_location(module_name, file_path)
            if not spec or not spec.loader:
                return None

            module = importlib.util.module_from_spec(spec)
            # 添加插件目录到搜索路径
            plugin_dir = os.path.dirname(file_path)
            if plugin_dir not in sys.path:
                sys.path.insert(0, plugin_dir)

            spec.loader.exec_module(module)

            # 查找插件类
            for name, obj in inspect.getmembers(module):
                if (inspect.isclass(obj) and issubclass(obj, BasePlugin)
                        and obj is not BasePlugin):
                    plugin = obj()
                    return plugin

        except Exception as e:
            logger.error(f"加载插件文件失败 {file_path}: {e}")

        return None

    def _load_manifest(self, dir_path: str) -> Optional[PluginMetadata]:
        """加载插件目录的 manifest 信息"""
        manifest_path = os.path.join(dir_path, "manifest.json")
        if not os.path.isfile(manifest_path):
            return None

        try:
            with open(manifest_path) as f:
                data = json.load(f)
            return PluginMetadata(
                name=data.get("name", os.path.basename(dir_path)),
                version=data.get("version", "0.1.0"),
                author=data.get("author", ""),
                description=data.get("description", ""),
                plugin_type=PluginType(data.get("type", "scanner")),
                dependencies=data.get("dependencies", []),
                homepage=data.get("homepage", ""),
                license=data.get("license", "MIT"),
            )
        except Exception as e:
            logger.warning(f"加载 manifest 失败 {manifest_path}: {e}")
            return None

    def _load_manifest_from_file(self, file_path: str) -> Optional[PluginMetadata]:
        """从 Python 文件提取元数据"""
        try:
            module_name = f"_manifest_{os.path.basename(file_path).replace('.py', '')}"
            spec = importlib.util.spec_from_file_location(module_name, file_path)
            if not spec or not spec.loader:
                return None

            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

            if hasattr(module, "metadata"):
                return module.metadata
            if hasattr(module, "__plugin_metadata__"):
                return module.__plugin_metadata__

        except Exception:
            pass
        return None

    def shutdown_all(self):
        """关闭所有插件"""
        with self._lock:
            for name, plugin in self._plugins.items():
                try:
                    plugin.shutdown()
                except Exception as e:
                    logger.error(f"关闭插件 '{name}' 失败: {e}")
            self._plugins.clear()