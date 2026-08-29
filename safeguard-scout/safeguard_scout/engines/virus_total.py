"""
VirusTotal 集成引擎

通过 VirusTotal API 对文件进行恶意软件检测。
需要 VIRUSTOTAL_API_KEY 环境变量。
"""

import os
import hashlib
import json
from typing import Optional

import httpx


class VirusTotalScanner:
    """VirusTotal 扫描器"""

    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY")
        self.enabled = bool(self.api_key)

    def is_available(self) -> bool:
        """检查 VirusTotal API 是否可用"""
        return self.enabled

    def scan_file(self, file_path: str) -> dict:
        """扫描文件（通过哈希查询）"""
        if not self.enabled:
            return {"status": "skipped", "message": "VirusTotal API 密钥未配置"}

        # 计算文件哈希
        sha256 = self._compute_hash(file_path)

        # 查询 VirusTotal
        return self._query_hash(sha256)

    def scan_bytes(self, data: bytes, filename: str = "") -> dict:
        """扫描文件内容"""
        if not self.enabled:
            return {"status": "skipped", "message": "VirusTotal API 密钥未配置"}

        sha256 = hashlib.sha256(data).hexdigest()
        return self._query_hash(sha256)

    def _compute_hash(self, file_path: str) -> str:
        """计算文件 SHA-256"""
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    def _query_hash(self, sha256: str) -> dict:
        """查询哈希值"""
        headers = {
            "x-apikey": self.api_key,
            "Accept": "application/json",
        }

        try:
            with httpx.Client(timeout=15) as client:
                response = client.get(
                    f"{self.BASE_URL}/files/{sha256}",
                    headers=headers,
                )

                if response.status_code == 404:
                    return {
                        "status": "not_found",
                        "message": "VirusTotal 数据库中未找到该文件记录",
                        "hash": sha256,
                    }

                response.raise_for_status()
                data = response.json()

                # 解析结果
                attributes = data.get("data", {}).get("attributes", {})
                last_analysis = attributes.get("last_analysis_stats", {})

                malicious = last_analysis.get("malicious", 0)
                suspicious = last_analysis.get("suspicious", 0)
                harmless = last_analysis.get("harmless", 0)
                undetected = last_analysis.get("undetected", 0)
                total = malicious + suspicious + harmless + undetected

                # 提取检测引擎名称
                engines = []
                results = attributes.get("last_analysis_results", {})
                for engine_name, result in results.items():
                    if result.get("category") in ("malicious", "suspicious"):
                        engines.append({
                            "name": engine_name,
                            "category": result.get("category"),
                            "result": result.get("result"),
                        })

                risk_level = "safe"
                if malicious > 0:
                    risk_level = "high"
                elif suspicious > 0:
                    risk_level = "medium"

                return {
                    "status": "completed",
                    "hash": sha256,
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                    "total_scanners": total,
                    "risk_level": risk_level,
                    "detected_engines": engines[:10],  # 最多返回 10 个
                    "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
                }

        except httpx.RequestError as e:
            return {
                "status": "error",
                "message": f"VirusTotal API 请求失败: {e}",
                "hash": sha256,
            }

    def upload_file(self, file_path: str) -> dict:
        """上传文件到 VirusTotal 扫描（用于未收录的文件）"""
        if not self.enabled:
            return {"status": "skipped", "message": "VirusTotal API 密钥未配置"}

        headers = {"x-apikey": self.api_key}

        try:
            with httpx.Client(timeout=120) as client:
                with open(file_path, "rb") as f:
                    files = {"file": (os.path.basename(file_path), f)}
                    response = client.post(
                        f"{self.BASE_URL}/files",
                        headers=headers,
                        files=files,
                    )

                response.raise_for_status()
                data = response.json()

                return {
                    "status": "uploaded",
                    "analysis_id": data.get("data", {}).get("id"),
                    "message": "文件已上传到 VirusTotal，分析可能需要几分钟",
                }

        except httpx.RequestError as e:
            return {
                "status": "error",
                "message": f"上传失败: {e}",
            }

    def get_report(self, analysis_id: str) -> dict:
        """获取分析报告"""
        if not self.enabled:
            return {"status": "skipped"}

        headers = {"x-apikey": self.api_key}

        try:
            with httpx.Client(timeout=15) as client:
                response = client.get(
                    f"{self.BASE_URL}/analyses/{analysis_id}",
                    headers=headers,
                )
                response.raise_for_status()
                return response.json()

        except httpx.RequestError as e:
            return {"status": "error", "message": str(e)}