"""
威胁情报集成模块

对接多种威胁情报源，提供 IOC 查询、威胁指标提取和情报共享能力。
对标 360 的威胁情报中心。

支持的情报源:
  - MISP (Malware Information Sharing Platform)
  - AlienVault OTX (Open Threat Exchange)
  - 本地威胁情报数据库
  - STIX/TAXII 协议
"""

import hashlib
import json
import logging
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Any
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


# ======================== 数据模型 ========================

@dataclass
class IOCIndicator:
    """威胁指标 (IOC)"""
    value: str                    # IOC 值 (IP, domain, hash, URL 等)
    indicator_type: str           # ip, domain, url, hash_md5, hash_sha256, email, etc.
    threat_type: str = ""         # 威胁类型
    severity: int = 0             # 严重程度 0-100
    confidence: int = 0           # 置信度 0-100
    description: str = ""
    source: str = ""              # 情报来源
    first_seen: str = ""
    last_seen: str = ""
    tags: list[str] = field(default_factory=list)
    reference: str = ""


@dataclass
class ThreatIntelResult:
    """威胁情报查询结果"""
    indicator: str
    indicator_type: str
    found: bool = False
    threat_score: int = 0          # 0-100
    severity: str = "unknown"      # none, low, medium, high, critical
    confidence: str = "unknown"    # none, low, medium, high
    sources: list[str] = field(default_factory=list)
    indicators: list[IOCIndicator] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    malware_families: list[str] = field(default_factory=list)
    related_hashes: list[str] = field(default_factory=list)
    related_domains: list[str] = field(default_factory=list)
    related_ips: list[str] = field(default_factory=list)
    summary: str = ""


# ======================== IOC 提取器 ========================

class IOCExtractor:
    """从文本中提取 IOC 指标"""

    IP_PATTERN = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')
    DOMAIN_PATTERN = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b')
    URL_PATTERN = re.compile(r'https?://[^\s<>"\'{}|\\^`\[\]]+(?:\.[^\s<>"\'{}|\\^`\[\]]+)+')
    MD5_PATTERN = re.compile(r'\b[a-fA-F0-9]{32}\b')
    SHA1_PATTERN = re.compile(r'\b[a-fA-F0-9]{40}\b')
    SHA256_PATTERN = re.compile(r'\b[a-fA-F0-9]{64}\b')
    EMAIL_PATTERN = re.compile(r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b')
    CVE_PATTERN = re.compile(r'\bCVE-\d{4}-\d{4,7}\b', re.IGNORECASE)

    def extract_all(self, text: str) -> list[IOCIndicator]:
        """从文本中提取所有 IOC"""
        indicators = []
        seen = set()

        for pattern, ioc_type in [
            (self.IP_PATTERN, "ip"),
            (self.URL_PATTERN, "url"),
            (self.SHA256_PATTERN, "hash_sha256"),
            (self.SHA1_PATTERN, "hash_sha1"),
            (self.MD5_PATTERN, "hash_md5"),
            (self.EMAIL_PATTERN, "email"),
            (self.CVE_PATTERN, "cve"),
        ]:
            for match in pattern.finditer(text):
                value = match.group().lower()
                if value not in seen:
                    seen.add(value)
                    indicators.append(IOCIndicator(
                        value=value,
                        indicator_type=ioc_type,
                    ))

        # 域名提取 (需要过滤掉 URL 和 IP 中的域名)
        for match in self.DOMAIN_PATTERN.finditer(text):
            value = match.group().lower()
            if value not in seen and not self._is_ip(value):
                # 排除常见域名
                common_domains = {"example.com", "test.com", "localhost", "domain.com"}
                if value not in common_domains and "." in value:
                    seen.add(value)
                    indicators.append(IOCIndicator(
                        value=value,
                        indicator_type="domain",
                    ))

        return indicators

    def extract_from_file(self, file_path: str) -> list[IOCIndicator]:
        """从文件中提取 IOC"""
        try:
            with open(file_path, "rb") as f:
                data = f.read()
            # 尝试解码
            text = data.decode("utf-8", errors="ignore")
            return self.extract_all(text)
        except Exception:
            return []

    def _is_ip(self, value: str) -> bool:
        try:
            parts = value.split(".")
            return len(parts) == 4 and all(0 <= int(p) <= 255 for p in parts if p.isdigit())
        except (ValueError, AttributeError):
            return False


# ======================== MISP 集成 ========================

class MISPIntegration:
    """MISP (Malware Information Sharing Platform) 集成

    对接 MISP 平台进行威胁情报共享和查询。
    """

    def __init__(self, base_url: str = "", api_key: str = ""):
        self.base_url = base_url or os.getenv("MISP_URL", "")
        self.api_key = api_key or os.getenv("MISP_API_KEY", "")
        self.enabled = bool(self.base_url and self.api_key)
        self._verify_ssl = os.getenv("MISP_VERIFY_SSL", "true").lower() == "true"

    def is_available(self) -> bool:
        return self.enabled

    def query_ioc(self, ioc_value: str, ioc_type: str = "") -> Optional[ThreatIntelResult]:
        """查询 IOC 在 MISP 中的信息"""
        if not self.enabled:
            return None

        try:
            import httpx
            headers = {
                "Authorization": self.api_key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            }

            payload = {
                "returnFormat": "json",
                "value": ioc_value,
                "type": ioc_type if ioc_type else None,
            }
            payload = {k: v for k, v in payload.items() if v is not None}

            with httpx.Client(
                verify=self._verify_ssl,
                timeout=30,
            ) as client:
                response = client.post(
                    f"{self.base_url}/attributes/restSearch",
                    headers=headers,
                    json=payload,
                )

                if response.status_code == 200:
                    return self._parse_response(response.json(), ioc_value, ioc_type)
                elif response.status_code == 404:
                    return ThreatIntelResult(
                        indicator=ioc_value,
                        indicator_type=ioc_type,
                        found=False,
                        summary="MISP 中未找到该 IOC",
                    )
                else:
                    logger.warning(f"MISP 查询失败: HTTP {response.status_code}")
                    return None

        except ImportError:
            logger.warning("httpx 未安装，无法使用 MISP 集成")
            return None
        except Exception as e:
            logger.error(f"MISP 查询异常: {e}")
            return None

    def _parse_response(self, data: dict, ioc_value: str, ioc_type: str) -> ThreatIntelResult:
        """解析 MISP 响应"""
        result = ThreatIntelResult(
            indicator=ioc_value,
            indicator_type=ioc_type or "",
            found=True,
            sources=["MISP"],
        )

        try:
            response = data.get("response", [])
            for item in response:
                attribute = item.get("Attribute", {})
                event = attribute.get("Event", {})

                # 提取标签
                for tag in event.get("Tag", []):
                    tag_name = tag.get("name", "")
                    if tag_name:
                        result.tags.append(tag_name)

                # 提取威胁评分
                threat_level = event.get("threat_level_id", "0")
                try:
                    result.threat_score = min(int(threat_level) * 25, 100)
                except (ValueError, TypeError):
                    pass

                # 提取相关信息
                related = attribute.get("RelatedAttribute", [])
                for rel in related:
                    rel_attr = rel.get("Attribute", {})
                    rel_type = rel_attr.get("type", "")
                    rel_value = rel_attr.get("value", "")
                    if rel_type in ("ip-src", "ip-dst") and rel_value not in result.related_ips:
                        result.related_ips.append(rel_value)
                    elif "domain" in rel_type and rel_value not in result.related_domains:
                        result.related_domains.append(rel_value)
                    elif "md5" in rel_type or "sha256" in rel_type:
                        if rel_value not in result.related_hashes:
                            result.related_hashes.append(rel_value)

                # 提取恶意软件家族
                for attr in [attribute] + [r.get("Attribute", {}) for r in related]:
                    if attr.get("category") == "Payload type":
                        malware = attr.get("value", "")
                        if malware and malware not in result.malware_families:
                            result.malware_families.append(malware)

        except Exception as e:
            logger.error(f"解析 MISP 响应失败: {e}")

        # 计算严重程度
        result.severity = self._score_to_severity(result.threat_score)
        result.confidence = "high" if result.threat_score > 50 else "medium"

        # 生成摘要
        if result.malware_families:
            result.summary = f"MISP 情报: 关联恶意软件家族 {', '.join(result.malware_families[:3])}"
        elif result.tags:
            result.summary = f"MISP 情报: 标签 {', '.join(result.tags[:3])}"
        else:
            result.summary = f"MISP 情报: 找到相关 IOC 记录"

        return result

    def _score_to_severity(self, score: int) -> str:
        if score >= 75:
            return "critical"
        elif score >= 50:
            return "high"
        elif score >= 25:
            return "medium"
        elif score > 0:
            return "low"
        return "unknown"


# ======================== AlienVault OTX 集成 ========================

class OTXIntegration:
    """AlienVault OTX (Open Threat Exchange) 集成

    对接 OTX 平台获取社区威胁情报。
    """

    BASE_URL = "https://otx.alienvault.com/api/v1"

    def __init__(self, api_key: str = ""):
        self.api_key = api_key or os.getenv("OTX_API_KEY", "")
        self.enabled = bool(self.api_key)

    def is_available(self) -> bool:
        return self.enabled

    def query_ioc(self, ioc_value: str, ioc_type: str = "") -> Optional[ThreatIntelResult]:
        """查询 IOC 在 OTX 中的信息"""
        if not self.enabled:
            return None

        try:
            import httpx
            headers = {"X-OTX-API-KEY": self.api_key}

            # 根据类型选择端点
            type_endpoints = {
                "ip": f"/indicators/IPv4/{ioc_value}",
                "domain": f"/indicators/domain/{ioc_value}",
                "hostname": f"/indicators/hostname/{ioc_value}",
                "url": f"/indicators/url/{ioc_value}",
                "hash_md5": f"/indicators/file/{ioc_value}",
                "hash_sha1": f"/indicators/file/{ioc_value}",
                "hash_sha256": f"/indicators/file/{ioc_value}",
            }

            endpoint = type_endpoints.get(ioc_type, "")
            if not endpoint:
                return None

            with httpx.Client(base_url=self.BASE_URL, headers=headers, timeout=30) as client:
                response = client.get(endpoint)

                if response.status_code == 200:
                    return self._parse_general_response(response.json(), ioc_value, ioc_type)
                elif response.status_code == 404:
                    return ThreatIntelResult(
                        indicator=ioc_value,
                        indicator_type=ioc_type,
                        found=False,
                        summary="OTX 中未找到该 IOC",
                    )
                else:
                    return None

        except ImportError:
            logger.warning("httpx 未安装，无法使用 OTX 集成")
            return None
        except Exception as e:
            logger.error(f"OTX 查询异常: {e}")
            return None

    def _parse_general_response(self, data: dict, ioc_value: str, ioc_type: str) -> ThreatIntelResult:
        """解析 OTX 通用响应"""
        result = ThreatIntelResult(
            indicator=ioc_value,
            indicator_type=ioc_type,
            found=True,
            sources=["AlienVault OTX"],
        )

        # 提取脉冲信息
        pulses = data.get("pulse_info", {}).get("pulses", [])
        for pulse in pulses[:5]:
            result.tags.extend(pulse.get("tags", []))
            if pulse.get("malware_families"):
                result.malware_families.extend(pulse.get("malware_families", []))

            # 提取相关 IOC
            for indicator in pulse.get("indicators", []):
                ind_type = indicator.get("type", "")
                ind_value = indicator.get("indicator", "")
                if "domain" in ind_type and ind_value not in result.related_domains:
                    result.related_domains.append(ind_value)
                elif "ip" in ind_type and ind_value not in result.related_ips:
                    result.related_ips.append(ind_value)

        # 去重
        result.tags = list(set(result.tags))
        result.malware_families = list(set(result.malware_families))

        # 计算威胁评分
        pulse_count = len(pulses)
        result.threat_score = min(pulse_count * 10, 100)
        if result.malware_families:
            result.threat_score = min(result.threat_score + 20, 100)

        result.severity = self._score_to_severity(result.threat_score)
        result.confidence = "medium" if pulse_count > 0 else "low"

        if result.malware_families:
            result.summary = f"OTX 情报: 关联 {', '.join(result.malware_families[:3])}"
        elif result.tags:
            result.summary = f"OTX 情报: 关联 {len(result.tags)} 个标签"
        else:
            result.summary = f"OTX 情报: 在 {pulse_count} 个脉冲中被引用"

        return result

    def _score_to_severity(self, score: int) -> str:
        if score >= 75:
            return "critical"
        elif score >= 50:
            return "high"
        elif score >= 25:
            return "medium"
        elif score > 0:
            return "low"
        return "unknown"


# ======================== 本地威胁情报数据库 ========================

class LocalThreatDB:
    """本地威胁情报数据库 (SQLite)

    存储和管理本地威胁情报数据，支持离线查询。
    """

    def __init__(self, db_path: Optional[str] = None):
        if db_path:
            self.db_path = db_path
        else:
            home = os.path.expanduser("~")
            self.db_path = os.path.join(home, ".safeguard", "threat_intel.db")

        self._local = threading.local()
        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        """获取数据库连接 (线程本地)"""
        if not hasattr(self._local, "conn") or self._local.conn is None:
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            self._local.conn = sqlite3.connect(self.db_path)
            self._local.conn.row_factory = sqlite3.Row
        return self._local.conn

    def _init_db(self):
        """初始化数据库表"""
        try:
            conn = self._get_conn()
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ioc_cache (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ioc_value TEXT NOT NULL UNIQUE,
                    ioc_type TEXT NOT NULL,
                    threat_score INTEGER DEFAULT 0,
                    severity TEXT DEFAULT 'unknown',
                    source TEXT DEFAULT '',
                    malware_family TEXT DEFAULT '',
                    tags TEXT DEFAULT '[]',
                    description TEXT DEFAULT '',
                    first_seen TEXT DEFAULT '',
                    last_seen TEXT DEFAULT '',
                    updated_at TEXT DEFAULT (datetime('now')),
                    UNIQUE(ioc_value, ioc_type)
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_ioc_value ON ioc_cache(ioc_value)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_ioc_type ON ioc_cache(ioc_type)
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS threat_feeds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    feed_name TEXT NOT NULL UNIQUE,
                    feed_url TEXT NOT NULL,
                    feed_type TEXT DEFAULT 'stix',
                    enabled INTEGER DEFAULT 1,
                    last_update TEXT DEFAULT '',
                    update_interval INTEGER DEFAULT 3600,
                    item_count INTEGER DEFAULT 0
                )
            """)
            conn.commit()
        except Exception as e:
            logger.error(f"初始化威胁情报数据库失败: {e}")

    def query_ioc(self, ioc_value: str, ioc_type: str = "") -> Optional[ThreatIntelResult]:
        """查询本地 IOC 缓存"""
        try:
            conn = self._get_conn()
            if ioc_type:
                cursor = conn.execute(
                    "SELECT * FROM ioc_cache WHERE ioc_value = ? AND ioc_type = ?",
                    (ioc_value, ioc_type),
                )
            else:
                cursor = conn.execute(
                    "SELECT * FROM ioc_cache WHERE ioc_value = ?",
                    (ioc_value,),
                )

            row = cursor.fetchone()
            if row:
                return ThreatIntelResult(
                    indicator=row["ioc_value"],
                    indicator_type=row["ioc_type"],
                    found=True,
                    threat_score=row["threat_score"],
                    severity=row["severity"],
                    sources=[row["source"]] if row["source"] else [],
                    tags=json.loads(row["tags"]),
                    summary=row["description"],
                )
            return None
        except Exception as e:
            logger.error(f"查询本地 IOC 失败: {e}")
            return None

    def store_ioc(self, ioc: IOCIndicator):
        """存储 IOC 到本地缓存"""
        try:
            conn = self._get_conn()
            conn.execute("""
                INSERT OR REPLACE INTO ioc_cache
                (ioc_value, ioc_type, threat_score, severity, source,
                 malware_family, tags, description, first_seen, last_seen, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
            """, (
                ioc.value, ioc.indicator_type, ioc.severity,
                self._score_to_severity(ioc.severity), ioc.source,
                ioc.threat_type, json.dumps(ioc.tags),
                ioc.description, ioc.first_seen, ioc.last_seen,
            ))
            conn.commit()
        except Exception as e:
            logger.error(f"存储 IOC 失败: {e}")

    def store_threat_intel_result(self, result: ThreatIntelResult):
        """存储威胁情报查询结果"""
        ioc = IOCIndicator(
            value=result.indicator,
            indicator_type=result.indicator_type,
            severity=result.threat_score,
            source=", ".join(result.sources),
            tags=result.tags,
            description=result.summary,
        )
        if result.malware_families:
            ioc.threat_type = result.malware_families[0]
        self.store_ioc(ioc)

    def get_stats(self) -> dict:
        """获取数据库统计"""
        try:
            conn = self._get_conn()
            total = conn.execute("SELECT COUNT(*) FROM ioc_cache").fetchone()[0]
            by_type = conn.execute(
                "SELECT ioc_type, COUNT(*) as cnt FROM ioc_cache GROUP BY ioc_type"
            ).fetchall()
            by_severity = conn.execute(
                "SELECT severity, COUNT(*) as cnt FROM ioc_cache GROUP BY severity"
            ).fetchall()

            return {
                "total_iocs": total,
                "by_type": {row["ioc_type"]: row["cnt"] for row in by_type},
                "by_severity": {row["severity"]: row["cnt"] for row in by_severity},
            }
        except Exception:
            return {"total_iocs": 0}

    def _score_to_severity(self, score: int) -> str:
        if score >= 75:
            return "critical"
        elif score >= 50:
            return "high"
        elif score >= 25:
            return "medium"
        elif score > 0:
            return "low"
        return "unknown"


# ======================== 威胁情报管理器 ========================

class ThreatIntelManager:
    """威胁情报管理器

    统一管理多个情报源，提供聚合查询和缓存功能。
    """

    def __init__(self):
        self.local_db = LocalThreatDB()
        self.misp = MISPIntegration()
        self.otx = OTXIntegration()
        self.ioc_extractor = IOCExtractor()
        self._cache_ttl = 3600  # 缓存有效期 1 小时
        self._query_cache: dict[str, tuple[float, ThreatIntelResult]] = {}

    def query(self, ioc_value: str, ioc_type: str = "") -> ThreatIntelResult:
        """查询 IOC 威胁情报 (聚合多个源)"""
        # 检查缓存
        cache_key = f"{ioc_type}:{ioc_value}" if ioc_type else ioc_value
        if cache_key in self._query_cache:
            timestamp, cached = self._query_cache[cache_key]
            if time.time() - timestamp < self._cache_ttl:
                return cached

        # 1. 查询本地数据库
        local_result = self.local_db.query_ioc(ioc_value, ioc_type)
        if local_result and local_result.found:
            self._query_cache[cache_key] = (time.time(), local_result)
            return local_result

        # 2. 聚合查询远程源
        results: list[ThreatIntelResult] = []

        for source in [self.misp, self.otx]:
            if source.is_available():
                try:
                    result = source.query_ioc(ioc_value, ioc_type)
                    if result and result.found:
                        results.append(result)
                        # 缓存到本地
                        self.local_db.store_threat_intel_result(result)
                except Exception as e:
                    logger.warning(f"威胁情报源查询失败: {e}")

        # 3. 合并结果
        if results:
            merged = self._merge_results(results, ioc_value, ioc_type)
            self._query_cache[cache_key] = (time.time(), merged)
            return merged

        # 4. 未找到
        not_found = ThreatIntelResult(
            indicator=ioc_value,
            indicator_type=ioc_type,
            found=False,
            summary="未在已有威胁情报源中找到该 IOC",
        )
        self._query_cache[cache_key] = (time.time(), not_found)
        return not_found

    def query_hash(self, file_hash: str) -> ThreatIntelResult:
        """查询文件哈希的威胁情报"""
        hash_type = "hash_sha256"
        if len(file_hash) == 32:
            hash_type = "hash_md5"
        elif len(file_hash) == 40:
            hash_type = "hash_sha1"
        elif len(file_hash) == 64:
            hash_type = "hash_sha256"

        return self.query(file_hash.lower(), hash_type)

    def extract_and_query(self, text: str) -> list[ThreatIntelResult]:
        """从文本中提取 IOC 并查询"""
        iocs = self.ioc_extractor.extract_all(text)
        results = []
        for ioc in iocs[:20]:  # 限制最多 20 个
            result = self.query(ioc.value, ioc.indicator_type)
            if result.found:
                results.append(result)
        return results

    def get_stats(self) -> dict:
        """获取威胁情报统计"""
        return {
            "local_db": self.local_db.get_stats(),
            "sources": {
                "misp": self.misp.is_available(),
                "otx": self.otx.is_available(),
            },
            "cache_size": len(self._query_cache),
        }

    def _merge_results(self, results: list[ThreatIntelResult], value: str, ioc_type: str) -> ThreatIntelResult:
        """合并多个源的查询结果"""
        merged = ThreatIntelResult(
            indicator=value,
            indicator_type=ioc_type,
            found=True,
        )

        max_score = 0
        all_sources = set()
        all_tags = set()
        all_malware = set()
        all_hashes = set()
        all_domains = set()
        all_ips = set()

        for r in results:
            if r.found:
                max_score = max(max_score, r.threat_score)
                if r.sources:
                    all_sources.update(r.sources)
                if r.tags:
                    all_tags.update(r.tags)
                if r.malware_families:
                    all_malware.update(r.malware_families)
                if r.related_hashes:
                    all_hashes.update(r.related_hashes)
                if r.related_domains:
                    all_domains.update(r.related_domains)
                if r.related_ips:
                    all_ips.update(r.related_ips)

        merged.threat_score = max_score
        merged.sources = list(all_sources)
        merged.tags = list(all_tags)
        merged.malware_families = list(all_malware)
        merged.related_hashes = list(all_hashes)
        merged.related_domains = list(all_domains)
        merged.related_ips = list(all_ips)

        # 合并严重程度
        if max_score >= 75:
            merged.severity = "critical"
            merged.confidence = "high"
        elif max_score >= 50:
            merged.severity = "high"
            merged.confidence = "high"
        elif max_score >= 25:
            merged.severity = "medium"
            merged.confidence = "medium"
        elif max_score > 0:
            merged.severity = "low"
            merged.confidence = "low"

        # 生成摘要
        parts = []
        if all_malware:
            parts.append(f"恶意软件: {', '.join(list(all_malware)[:3])}")
        if all_tags:
            parts.append(f"标签: {', '.join(list(all_tags)[:3])}")
        if all_sources:
            parts.append(f"来源: {', '.join(all_sources)}")
        merged.summary = "; ".join(parts) if parts else f"在 {len(all_sources)} 个情报源中找到匹配"

        return merged

    def clear_cache(self):
        """清除查询缓存"""
        self._query_cache.clear()