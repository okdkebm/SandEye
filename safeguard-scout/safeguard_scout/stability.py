"""
稳定性保障模块

提供资源限制、错误恢复、重试机制、超时控制和健康监控。
确保 Safeguard 在长时间运行和高负载下保持稳定。
"""

import asyncio
import functools
import logging
import os
import signal
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Optional, TypeVar

logger = logging.getLogger(__name__)

T = TypeVar("T")


# ======================== 资源限制 ========================

@dataclass
class ResourceLimits:
    """资源限制配置"""
    max_file_size: int = 500 * 1024 * 1024  # 500MB
    max_memory_usage: int = 1024 * 1024 * 1024  # 1GB
    max_scan_time: int = 300  # 5 分钟
    max_concurrent_scans: int = 4
    max_plugins: int = 50
    max_history_entries: int = 1000
    max_temp_files: int = 100
    temp_dir: str = ""


class ResourceMonitor:
    """资源监控器

    监控 CPU、内存、磁盘使用情况，防止资源耗尽。
    """

    def __init__(self, limits: Optional[ResourceLimits] = None):
        self.limits = limits or ResourceLimits()
        self._current_scans = 0
        self._lock = threading.Lock()
        self._scan_times: list[float] = []
        self._warnings: list[str] = []

    def acquire_scan_slot(self) -> bool:
        """获取扫描槽位"""
        with self._lock:
            if self._current_scans >= self.limits.max_concurrent_scans:
                logger.warning(
                    f"并发扫描数已达上限 ({self.limits.max_concurrent_scans})"
                )
                return False
            self._current_scans += 1
            return True

    def release_scan_slot(self):
        """释放扫描槽位"""
        with self._lock:
            self._current_scans = max(0, self._current_scans - 1)

    def check_file_size(self, file_path: str) -> bool:
        """检查文件大小是否在限制内"""
        try:
            size = os.path.getsize(file_path)
            if size > self.limits.max_file_size:
                logger.warning(
                    f"文件超过大小限制: {file_path} "
                    f"({size / 1024 / 1024:.1f}MB > "
                    f"{self.limits.max_file_size / 1024 / 1024:.1f}MB)"
                )
                return False
            return True
        except (OSError, FileNotFoundError):
            return False

    def check_memory(self) -> bool:
        """检查内存使用是否在限制内"""
        try:
            import psutil
            process = psutil.Process(os.getpid())
            memory_mb = process.memory_info().rss / 1024 / 1024
            limit_mb = self.limits.max_memory_usage / 1024 / 1024
            if memory_mb > limit_mb * 0.9:
                logger.warning(f"内存使用超过 90%: {memory_mb:.0f}MB / {limit_mb:.0f}MB")
                return False
            return True
        except ImportError:
            # psutil 未安装，跳过检查
            return True
        except Exception:
            return True

    def record_scan_time(self, elapsed: float):
        """记录扫描耗时"""
        with self._lock:
            self._scan_times.append(elapsed)
            # 只保留最近 100 条
            if len(self._scan_times) > 100:
                self._scan_times = self._scan_times[-100:]

    def get_avg_scan_time(self) -> float:
        """获取平均扫描耗时"""
        with self._lock:
            if not self._scan_times:
                return 0.0
            return sum(self._scan_times) / len(self._scan_times)

    def get_stats(self) -> dict:
        """获取资源监控统计"""
        stats = {
            "current_scans": self._current_scans,
            "max_concurrent": self.limits.max_concurrent_scans,
            "avg_scan_time": round(self.get_avg_scan_time(), 2),
            "warnings": len(self._warnings),
        }
        try:
            import psutil
            process = psutil.Process(os.getpid())
            stats["memory_mb"] = round(process.memory_info().rss / 1024 / 1024, 1)
            stats["cpu_percent"] = process.cpu_percent(interval=0.1)
        except (ImportError, Exception):
            pass
        return stats


# ======================== 重试机制 ========================

class RetryStrategy(Enum):
    """重试策略"""
    FIXED = "fixed"          # 固定间隔
    EXPONENTIAL = "exp"      # 指数退避
    LINEAR = "linear"        # 线性递增


@dataclass
class RetryConfig:
    """重试配置"""
    max_retries: int = 3
    base_delay: float = 1.0  # 初始延迟（秒）
    max_delay: float = 60.0  # 最大延迟
    strategy: RetryStrategy = RetryStrategy.EXPONENTIAL
    retryable_exceptions: tuple = (IOError, TimeoutError, ConnectionError)
    on_retry: Optional[Callable] = None


def with_retry(config: Optional[RetryConfig] = None):
    """重试装饰器

    用法:
        @with_retry(RetryConfig(max_retries=3))
        def unstable_function():
            ...
    """
    cfg = config or RetryConfig()

    def decorator(func: Callable[..., T]) -> Callable[..., T]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            last_exception = None
            for attempt in range(cfg.max_retries + 1):
                try:
                    return func(*args, **kwargs)
                except cfg.retryable_exceptions as e:
                    last_exception = e
                    if attempt < cfg.max_retries:
                        delay = _calculate_delay(attempt, cfg)
                        logger.warning(
                            f"重试 {func.__name__} (第 {attempt + 1}/{cfg.max_retries} 次): {e}, "
                            f"等待 {delay:.1f}s"
                        )
                        if cfg.on_retry:
                            cfg.on_retry(attempt, e)
                        time.sleep(delay)
                    else:
                        logger.error(
                            f"重试耗尽 {func.__name__} ({cfg.max_retries} 次): {e}"
                        )
                        raise
            raise last_exception  # type: ignore

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> T:
            last_exception = None
            for attempt in range(cfg.max_retries + 1):
                try:
                    return await func(*args, **kwargs)
                except cfg.retryable_exceptions as e:
                    last_exception = e
                    if attempt < cfg.max_retries:
                        delay = _calculate_delay(attempt, cfg)
                        logger.warning(
                            f"异步重试 {func.__name__} "
                            f"(第 {attempt + 1}/{cfg.max_retries} 次): {e}"
                        )
                        if cfg.on_retry:
                            cfg.on_retry(attempt, e)
                        await asyncio.sleep(delay)
                    else:
                        logger.error(
                            f"异步重试耗尽 {func.__name__} ({cfg.max_retries} 次): {e}"
                        )
                        raise
            raise last_exception  # type: ignore

        if asyncio.iscoroutinefunction(func):
            return async_wrapper  # type: ignore
        return wrapper

    return decorator


def _calculate_delay(attempt: int, config: RetryConfig) -> float:
    """计算延迟时间"""
    if config.strategy == RetryStrategy.FIXED:
        return config.base_delay
    elif config.strategy == RetryStrategy.EXPONENTIAL:
        delay = config.base_delay * (2 ** attempt)
        return min(delay, config.max_delay)
    elif config.strategy == RetryStrategy.LINEAR:
        delay = config.base_delay * (attempt + 1)
        return min(delay, config.max_delay)
    return config.base_delay


# ======================== 超时控制 ========================

class TimeoutError(Exception):
    """超时异常"""
    pass


def with_timeout(seconds: float, error_message: str = "操作超时"):
    """超时装饰器

    用法:
        @with_timeout(30)
        def slow_function():
            ...
    """
    def decorator(func: Callable[..., T]) -> Callable[..., T]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            if seconds <= 0:
                return func(*args, **kwargs)

            result = [None]
            exception = [None]
            event = threading.Event()

            def worker():
                try:
                    result[0] = func(*args, **kwargs)
                except Exception as e:
                    exception[0] = e
                finally:
                    event.set()

            thread = threading.Thread(target=worker, daemon=True)
            thread.start()

            if not event.wait(timeout=seconds):
                raise TimeoutError(error_message)

            if exception[0]:
                raise exception[0]

            return result[0]

        return wrapper
    return decorator


# ======================== 错误恢复 ========================

class CircuitBreaker:
    """断路器模式

    当操作失败次数超过阈值时，暂时断开以保护系统。
    之后尝试半开状态恢复。
    """

    class State(Enum):
        CLOSED = "closed"          # 正常
        OPEN = "open"              # 断开
        HALF_OPEN = "half_open"    # 半开

    def __init__(
        self,
        name: str,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        half_open_max_retries: int = 3,
    ):
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.half_open_max_retries = half_open_max_retries

        self.state = self.State.CLOSED
        self.failure_count = 0
        self.half_open_retries = 0
        self.last_failure_time = 0.0
        self._lock = threading.Lock()

    def call(self, func: Callable[..., T], *args: Any, **kwargs: Any) -> T:
        """执行受保护的操作"""
        with self._lock:
            if self.state == self.State.OPEN:
                if time.time() - self.last_failure_time >= self.recovery_timeout:
                    logger.info(f"断路器 '{self.name}' 尝试半开恢复")
                    self.state = self.State.HALF_OPEN
                else:
                    raise CircuitBreakerOpenError(
                        f"断路器 '{self.name}' 已断开 "
                        f"(恢复剩余 {self.recovery_timeout - (time.time() - self.last_failure_time):.0f}s)"
                    )

        try:
            result = func(*args, **kwargs)

            with self._lock:
                if self.state == self.State.HALF_OPEN:
                    self.half_open_retries += 1
                    if self.half_open_retries >= self.half_open_max_retries:
                        logger.info(f"断路器 '{self.name}' 恢复关闭")
                        self.state = self.State.CLOSED
                        self.failure_count = 0
                        self.half_open_retries = 0

            return result

        except Exception as e:
            with self._lock:
                self.failure_count += 1
                self.last_failure_time = time.time()

                if self.failure_count >= self.failure_threshold:
                    self.state = self.State.OPEN
                    logger.warning(
                        f"断路器 '{self.name}' 已断开 "
                        f"(失败 {self.failure_count}/{self.failure_threshold} 次)"
                    )

                if self.state == self.State.HALF_OPEN:
                    self.state = self.State.OPEN
                    logger.warning(f"断路器 '{self.name}' 半开状态恢复失败")

            raise

    def reset(self):
        """重置断路器"""
        with self._lock:
            self.state = self.State.CLOSED
            self.failure_count = 0
            self.half_open_retries = 0
            logger.info(f"断路器 '{self.name}' 已重置")


class CircuitBreakerOpenError(Exception):
    """断路器断开异常"""
    pass


# ======================== 优雅关闭 ========================

class GracefulShutdown:
    """优雅关闭管理器

    处理 SIGINT/SIGTERM 信号，确保资源正确释放。
    """

    def __init__(self):
        self._shutdown_requested = False
        self._handlers: list[Callable] = []
        self._lock = threading.Lock()

    def register_handler(self, handler: Callable):
        """注册关闭处理器"""
        with self._lock:
            self._handlers.append(handler)

    def request_shutdown(self, signum=None, frame=None):
        """请求关闭"""
        with self._lock:
            if self._shutdown_requested:
                return
            self._shutdown_requested = True
            logger.info("收到关闭信号，开始优雅关闭...")

        # 执行所有处理器
        for handler in self._handlers:
            try:
                handler()
            except Exception as e:
                logger.error(f"关闭处理器失败: {e}")

    @property
    def is_shutdown_requested(self) -> bool:
        return self._shutdown_requested

    def install_signal_handlers(self):
        """安装信号处理器"""
        if sys.platform != "win32":
            signal.signal(signal.SIGINT, self.request_shutdown)
            signal.signal(signal.SIGTERM, self.request_shutdown)


# ======================== 健康检查 ========================

@dataclass
class HealthStatus:
    """健康状态"""
    status: str  # healthy, degraded, unhealthy
    checks: dict = field(default_factory=dict)
    details: str = ""


class HealthChecker:
    """健康检查器

    定期检查系统各组件的健康状态。
    """

    def __init__(self):
        self._checks: dict[str, Callable[[], bool]] = {}
        self._results: dict[str, bool] = {}
        self._last_check: float = 0.0

    def register_check(self, name: str, check_fn: Callable[[], bool]):
        """注册健康检查"""
        self._checks[name] = check_fn

    def check_all(self) -> HealthStatus:
        """执行所有检查"""
        self._results = {}
        degraded = False

        for name, check_fn in self._checks.items():
            try:
                result = check_fn()
                self._results[name] = result
                if not result:
                    degraded = True
            except Exception as e:
                self._results[name] = False
                degraded = True
                logger.error(f"健康检查 '{name}' 失败: {e}")

        self._last_check = time.time()

        if all(self._results.values()):
            return HealthStatus(
                status="healthy",
                checks=self._results,
                details="所有检查通过",
            )
        elif degraded:
            failed = [k for k, v in self._results.items() if not v]
            return HealthStatus(
                status="degraded",
                checks=self._results,
                details=f"以下检查失败: {', '.join(failed)}",
            )
        else:
            return HealthStatus(
                status="unhealthy",
                checks=self._results,
                details="所有检查均失败",
            )


# ======================== 全局稳定性管理器 ========================

class StabilityManager:
    """全局稳定性管理器

    统一管理资源监控、重试、断路器、健康检查等。
    """

    def __init__(self):
        self.resource_monitor = ResourceMonitor()
        self.shutdown_manager = GracefulShutdown()
        self.health_checker = HealthChecker()
        self._circuit_breakers: dict[str, CircuitBreaker] = {}
        self._executor = ThreadPoolExecutor(
            max_workers=4,
            thread_name_prefix="safeguard_worker",
        )

        # 注册默认健康检查
        self.health_checker.register_check("resource", self._check_resource)
        self.health_checker.register_check("disk", self._check_disk)

    def get_circuit_breaker(self, name: str, **kwargs) -> CircuitBreaker:
        """获取或创建断路器"""
        if name not in self._circuit_breakers:
            self._circuit_breakers[name] = CircuitBreaker(name=name, **kwargs)
        return self._circuit_breakers[name]

    def get_executor(self) -> ThreadPoolExecutor:
        """获取线程池执行器"""
        return self._executor

    def _check_resource(self) -> bool:
        """资源健康检查"""
        return self.resource_monitor.check_memory()

    def _check_disk(self) -> bool:
        """磁盘健康检查"""
        try:
            temp_dir = self.resource_monitor.limits.temp_dir or tempfile.gettempdir()
            usage = os.statvfs(temp_dir) if hasattr(os, 'statvfs') else None
            if usage:
                free_gb = usage.f_frsize * usage.f_bavail / 1024 / 1024 / 1024
                return free_gb > 0.5  # 至少 500MB 可用
            return True
        except Exception:
            return True

    def shutdown(self):
        """关闭稳定性管理器"""
        logger.info("正在关闭稳定性管理器...")
        self._executor.shutdown(wait=False)
        logger.info("稳定性管理器已关闭")


# 全局实例
import tempfile

stability = StabilityManager()


# ======================== 便捷 API ========================

def get_stability() -> StabilityManager:
    """获取全局稳定性管理器"""
    return stability


def resource_monitor() -> ResourceMonitor:
    """获取资源监控器"""
    return stability.resource_monitor


def shutdown_handler() -> GracefulShutdown:
    """获取关闭管理器"""
    return stability.shutdown_manager


def health_check() -> HealthStatus:
    """执行健康检查"""
    return stability.health_checker.check_all()


def circuit_breaker(name: str, **kwargs) -> CircuitBreaker:
    """获取断路器"""
    return stability.get_circuit_breaker(name, **kwargs)


def run_with_limits(func: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """在资源限制下执行函数"""
    monitor = resource_monitor()

    # 检查扫描槽位
    if not monitor.acquire_scan_slot():
        raise RuntimeError("资源不足：扫描槽位已满")

    try:
        return func(*args, **kwargs)
    finally:
        monitor.release_scan_slot()