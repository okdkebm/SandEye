"""
Safeguard 内置插件

提供以下内置检测插件：
1. YaraScannerPlugin - YARA 规则扫描
2. FileTypeAnalyzerPlugin - 文件类型深度分析
3. EntropyAnalyzerPlugin - 熵分析
4. HashLookupPlugin - 哈希查询
"""

import hashlib
import math
import os
import re
import subprocess
from pathlib import Path
from typing import Optional

from ..plugin_system import BasePlugin, PluginMetadata, PluginResult, PluginType


# ======================== YARA 扫描插件 ========================

class YaraScannerPlugin(BasePlugin):
    """YARA 规则扫描插件

    使用 YARA 规则对文件进行恶意软件模式匹配。
    对标 360 的鲲鹏引擎 (YARA 规则匹配)
    """

    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="yara_scanner",
            version="1.0.0",
            author="Safeguard Team",
            description="YARA 规则扫描引擎 - 基于规则的恶意软件模式匹配",
            plugin_type=PluginType.SCANNER,
            dependencies=["yara-python>=4.0"],
        )

    def __init__(self, config: Optional[dict] = None):
        super().__init__(config)
        self._yara = None
        self._rules = None
        self._rules_path = self.get_config("rules_path", "")

    def initialize(self) -> bool:
        """初始化 YARA 引擎"""
        if self._yara is not None:
            return True

        try:
            import yara
            self._yara = yara

            # 加载规则
            if self._rules_path and os.path.exists(self._rules_path):
                try:
                    self._rules = self._yara.load(self._rules_path)
                except Exception as e:
                    # 尝试编译规则文件
                    if os.path.isdir(self._rules_path):
                        self._rules = self._compile_rules_from_dir(self._rules_path)
                    elif self._rules_path.endswith(".yar") or self._rules_path.endswith(".yara"):
                        self._rules = self._compile_rules_from_file(self._rules_path)

            # 如果没有加载任何规则，使用内置规则
            if self._rules is None:
                self._rules = self._compile_builtin_rules()

            return True

        except ImportError:
            # YARA 未安装，仍然标记为可用，但会使用内置简化规则
            self._yara = None
            return True

    def is_available(self) -> bool:
        return True  # 即使没有 yara 库也能使用简化规则

    def scan(self, target: str, **kwargs) -> PluginResult:
        """扫描文件"""
        if not os.path.isfile(target):
            return PluginResult(
                plugin_name=self.metadata.name,
                plugin_version=self.metadata.version,
                status="error",
                error_message=f"文件不存在: {target}",
            )

        self._total_scans += 1

        try:
            with open(target, "rb") as f:
                data = f.read()

            findings = []
            risk_score = 0.0

            if self._yara and self._rules:
                # 使用 YARA 库扫描
                matches = self._rules.match(data=data)
                for match in matches:
                    finding = {
                        "rule": match.rule,
                        "namespace": match.namespace,
                        "tags": list(match.tags),
                        "meta": match.meta,
                        "strings": [
                            {
                                "identifier": s[1],
                                "offset": s[0],
                                "data": s[2].hex()[:32],
                            }
                            for s in match.strings[:10]
                        ],
                    }
                    findings.append(finding)

                    # 根据规则元数据计算风险
                    severity = match.meta.get("severity", "medium")
                    severity_scores = {"low": 0.3, "medium": 0.5, "high": 0.7, "critical": 0.9}
                    risk_score = max(risk_score, severity_scores.get(severity, 0.5))

            else:
                # 使用内置简化规则
                findings = self._builtin_scan(data, target)
                risk_score = len(findings) * 0.3

            risk_score = min(risk_score, 1.0)
            risk_level = self._score_to_level(risk_score)

            if findings:
                status = "infected" if risk_score > 0.5 else "suspicious"
            else:
                status = "clean"

            return PluginResult(
                plugin_name=self.metadata.name,
                plugin_version=self.metadata.version,
                status=status,
                risk_score=risk_score,
                risk_level=risk_level,
                findings=findings,
                details={
                    "yara_available": self._yara is not None,
                    "rules_loaded": self._rules is not None,
                    "total_matches": len(findings),
                },
            )

        except Exception as e:
            self._total_errors += 1
            return PluginResult(
                plugin_name=self.metadata.name,
                plugin_version=self.metadata.version,
                status="error",
                error_message=str(e),
            )

    def _compile_rules_from_dir(self, dir_path: str):
        """从目录编译 YARA 规则"""
        try:
            rules = None
            for root, _, files in os.walk(dir_path):
                for f in files:
                    if f.endswith((".yar", ".yara")):
                        filepath = os.path.join(root, f)
                        if rules is None:
                            rules = self._yara.compile(filepath=filepath)
                        else:
                            new_rules = self._yara.compile(filepath=filepath)
                            rules = self._yara.compile(
                                sources={"rules": rules, "new": new_rules}
                            ) if False else rules  # Fallback
            return rules
        except Exception:
            return None

    def _compile_rules_from_file(self, file_path: str):
        """从单个文件编译 YARA 规则"""
        try:
            return self._yara.compile(filepath=file_path)
        except Exception:
            return None

    def _compile_builtin_rules(self):
        """编译内置 YARA 规则"""
        if not self._yara:
            return None

        builtin_rules = """
rule Suspicious_Strings {
    meta:
        description = "Detects suspicious strings in files"
        severity = "medium"
    strings:
        $s1 = "CreateRemoteThread" nocase
        $s2 = "VirtualAllocEx" nocase
        $s3 = "WriteProcessMemory" nocase
        $s4 = "IsDebuggerPresent" nocase
        $s5 = "GetAsyncKeyState" nocase
        $s6 = "URLDownloadToFile" nocase
        $s7 = "WinExec" nocase
        $s8 = "ShellExecute" nocase
        $s9 = "MiniDumpWriteDump" nocase
        $s10 = "NtCreateThreadEx" nocase
    condition:
        any of them
}

rule Crypto_Miner {
    meta:
        description = "Detects cryptocurrency mining indicators"
        severity = "high"
    strings:
        $s1 = "stratum+tcp" nocase
        $s2 = "minerd" nocase
        $s3 = "xmrig" nocase
        $s4 = "ethash" nocase
        $s5 = "cryptonight" nocase
    condition:
        any of them
}

rule Ransomware_Indicators {
    meta:
        description = "Detects ransomware indicators"
        severity = "critical"
    strings:
        $s1 = "encrypt" nocase
        $s2 = "decrypt" nocase
        $s3 = "ransom" nocase
        $s4 = ".crypted" nocase
        $s5 = "README.txt" nocase
        $s6 = "bitcoin" nocase
    condition:
        3 of them
}

rule Anti_Debug {
    meta:
        description = "Detects anti-debugging techniques"
        severity = "medium"
    strings:
        $s1 = "IsDebuggerPresent" nocase
        $s2 = "NtQueryInformationProcess" nocase
        $s3 = "CheckRemoteDebuggerPresent" nocase
        $s4 = "OutputDebugString" nocase
        $s5 = "ptrace" nocase
        $s6 = "TRACE_CHK" nocase
    condition:
        any of them
}

rule Network_Indicators {
    meta:
        description = "Detects network communication indicators"
        severity = "low"
    strings:
        $http = "http://" nocase
        $https = "https://" nocase
        $dns = "dns://" nocase
        $socket = "socket" nocase
        $connect = "connect" nocase
    condition:
        3 of them
}

rule Packer_Detect {
    meta:
        description = "Detects common packer signatures"
        severity = "high"
    strings:
        $upx0 = "UPX0"
        $upx1 = "UPX1"
        $upx = "UPX!" nocase
        $aspack = "aspack" nocase
        $themida = "Themida" nocase
        $vmprotect = "VMProtect" nocase
        $mpress = "MPRESS" nocase
    condition:
        any of them
}
"""
        try:
            return self._yara.compile(source=builtin_rules)
        except Exception:
            return None

    def _builtin_scan(self, data: bytes, filepath: str) -> list[dict]:
        """内置简化扫描 (无 YARA 库时使用)"""
        findings = []
        text = ""
        try:
            text = data.decode("utf-8", errors="ignore").lower()
        except Exception:
            pass

        # 检查可疑 API
        suspicious_apis = [
            "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
            "IsDebuggerPresent", "GetAsyncKeyState", "URLDownloadToFile",
            "WinExec", "ShellExecute", "MiniDumpWriteDump",
        ]
        found_apis = [api for api in suspicious_apis if api.lower() in text]
        if found_apis:
            findings.append({
                "rule": "Suspicious_API_Strings",
                "meta": {"severity": "medium", "description": "发现可疑 API 调用"},
                "data": found_apis,
            })

        # 检查挖矿特征
        mining_patterns = ["stratum", "xmrig", "minerd", "ethash", "cryptonight"]
        found_mining = [p for p in mining_patterns if p in text]
        if found_mining:
            findings.append({
                "rule": "Crypto_Mining_Indicators",
                "meta": {"severity": "high", "description": "发现加密货币挖矿特征"},
                "data": found_mining,
            })

        # 检查勒索软件特征
        ransomware_patterns = ["encrypt", "ransom", "bitcoin", "wallet", "decrypt"]
        count = sum(1 for p in ransomware_patterns if p in text)
        if count >= 3:
            findings.append({
                "rule": "Ransomware_Indicators",
                "meta": {"severity": "critical", "description": "发现勒索软件特征"},
                "data": {"matched_count": count},
            })

        return findings

    def _score_to_level(self, score: float) -> str:
        if score >= 0.8:
            return "critical"
        elif score >= 0.6:
            return "high"
        elif score >= 0.4:
            return "medium"
        elif score >= 0.2:
            return "low"
        return "safe"


# ======================== 文件类型分析插件 ========================

class FileTypeAnalyzerPlugin(BasePlugin):
    """文件类型深度分析插件

    检测文件真实类型、双扩展名混淆、魔数签名等。
    """

    # 文件魔数签名
    MAGIC_SIGNATURES = {
        b"MZ": ("PE", "Windows 可执行文件"),
        b"\x7fELF": ("ELF", "Linux 可执行文件"),
        b"\xfe\xed\xfa": ("Mach-O", "macOS 可执行文件 (32位)"),
        b"\xfe\xed\xfa\xce": ("Mach-O", "macOS 可执行文件 (64位)"),
        b"\xca\xfe\xba\xbe": ("Mach-O", "macOS 通用二进制"),
        b"\xcf\xfa\xed\xfe": ("Mach-O", "macOS 可执行文件 (Intel 32位)"),
        b"\xce\xfa\xed\xfe": ("Mach-O", "macOS 可执行文件 (Intel 64位)"),
        b"\x50\x4b\x03\x04": ("ZIP", "ZIP 压缩包"),
        b"\x50\x4b\x05\x06": ("ZIP", "ZIP 空压缩包"),
        b"\x50\x4b\x07\x08": ("ZIP", "ZIP 分卷压缩包"),
        b"\x1f\x8b": ("GZIP", "GZIP 压缩文件"),
        b"\x42\x5a\x68": ("BZ2", "Bzip2 压缩文件"),
        b"\xfd\x37\x7a\x58\x5a": ("XZ", "XZ 压缩文件"),
        b"\x89\x50\x4e\x47": ("PNG", "PNG 图片"),
        b"\xff\xd8\xff": ("JPEG", "JPEG 图片"),
        b"\x47\x49\x46": ("GIF", "GIF 图片"),
        b"\x25\x50\x44\x46": ("PDF", "PDF 文档"),
        b"\xd0\xcf\x11\xe0": ("OLE2", "OLE2 复合文档 (Office 97-2003)"),
        b"\x25\x21": ("PS", "PostScript 文件"),
        b"\x7b\x5c\x72\x74\x66": ("RTF", "RTF 富文本"),
        b"\x1a\x45\xdf\xa3": ("MKV", "Matroska 媒体文件"),
        b"\x00\x00\x00\x18\x66\x74\x79\x70": ("MP4", "MP4 视频"),
        b"\x52\x61\x72\x21": ("RAR", "RAR 压缩包"),
        b"\x52\x49\x46\x46": ("AVI", "AVI 视频"),
        b"\x4d\x54\x68\x64": ("MIDI", "MIDI 音频"),
        b"\x4f\x67\x67\x53": ("OGG", "OGG 音频"),
        b"\x49\x44\x33": ("MP3", "MP3 音频 (ID3)"),
        b"\x23\x21": ("SCRIPT", "Shebang 脚本"),
        b"\x3c\x3f\x78\x6d\x6c": ("XML", "XML 文件"),
        b"\x3c\x21\x44\x4f\x43\x54\x59\x50\x45": ("HTML", "HTML 文档 (DOCTYPE)"),
        b"\x3c\x68\x74\x6d\x6c": ("HTML", "HTML 文档"),
        b"\xef\xbb\xbf": ("UTF8-BOM", "UTF-8 BOM 文本"),
        b"\xfe\xff": ("UTF16-BE", "UTF-16 BE 文本"),
        b"\xff\xfe": ("UTF16-LE", "UTF-16 LE 文本"),
    }

    SUSPICIOUS_EXTENSIONS = {
        ".exe", ".dll", ".scr", ".msi", ".vbs", ".ps1",
        ".bat", ".cmd", ".jar", ".apk", ".appimage",
        ".com", ".pif", ".gadget", ".cpl", ".msp",
        ".hta", ".wsf", ".wsh", ".psm1", ".psd1",
        ".vbe", ".jse", ".js", ".jse", ".vba",
    }

    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="file_type_analyzer",
            version="1.0.0",
            author="Safeguard Team",
            description="文件类型深度分析 - 检测文件真实类型、混淆和伪装",
            plugin_type=PluginType.ANALYZER,
        )

    def scan(self, target: str, **kwargs) -> PluginResult:
        if not os.path.isfile(target):
            return PluginResult(
                plugin_name=self.metadata.name,
                plugin_version=self.metadata.version,
                status="error",
                error_message=f"文件不存在: {target}",
            )

        self._total_scans += 1
        findings = []
        risk_score = 0.0

        try:
            filename = os.path.basename(target)
            ext = os.path.splitext(target)[1].lower()
            file_size = os.path.getsize(target)

            # 读取文件头
            with open(target, "rb") as f:
                header = f.read(16)

            # 1. 检测真实文件类型
            detected_type = "unknown"
            detected_desc = "未知"
            for magic, (ftype, desc) in self.MAGIC_SIGNATURES.items():
                if header.startswith(magic):
                    detected_type = ftype
                    detected_desc = desc
                    break

            # 2. 检查扩展名与真实类型是否匹配
            ext_type_map = {
                ".exe": "PE", ".dll": "PE", ".scr": "PE",
                ".zip": "ZIP", ".rar": "RAR",
                ".pdf": "PDF", ".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG",
                ".gif": "GIF", ".mp4": "MP4", ".mkv": "MKV",
                ".doc": "OLE2", ".xls": "OLE2", ".ppt": "OLE2",
                ".docx": "ZIP", ".xlsx": "ZIP", ".pptx": "ZIP",
            }

            expected_type = ext_type_map.get(ext)
            if expected_type and expected_type != detected_type and detected_type != "unknown":
                if detected_type in ("ZIP", "OLE2") and ext in (".docx", ".xlsx", ".pptx"):
                    pass  # Office Open XML 是 ZIP 格式，正常
                else:
                    findings.append({
                        "type": "type_mismatch",
                        "severity": "high",
                        "message": f"扩展名 '{ext}' 与真实类型 '{detected_type}' 不匹配",
                        "expected": expected_type,
                        "actual": detected_type,
                    })
                    risk_score = max(risk_score, 0.7)

            # 3. 检查双扩展名
            if filename.count(".") > 1:
                parts = filename.split(".")
                for i in range(len(parts) - 1):
                    part = f".{parts[i].lower()}"
                    if part in self.SUSPICIOUS_EXTENSIONS:
                        findings.append({
                            "type": "double_extension",
                            "severity": "high",
                            "message": f"检测到双扩展名混淆: {filename}",
                            "hidden_extension": part,
                        })
                        risk_score = max(risk_score, 0.6)
                        break

            # 4. 检查可疑扩展名
            if ext in self.SUSPICIOUS_EXTENSIONS:
                findings.append({
                    "type": "suspicious_extension",
                    "severity": "medium",
                    "message": f"检测到可执行文件类型: {ext}",
                    "extension": ext,
                })
                risk_score = max(risk_score, 0.4)

            # 5. 检查文件大小为 0
            if file_size == 0:
                findings.append({
                    "type": "empty_file",
                    "severity": "low",
                    "message": "文件为空",
                })

            # 6. 检查超大文件
            if file_size > 100 * 1024 * 1024:
                findings.append({
                    "type": "oversized_file",
                    "severity": "low",
                    "message": f"文件体积过大: {file_size / 1024 / 1024:.1f}MB",
                    "size_mb": file_size / 1024 / 1024,
                })

            risk_score = min(risk_score, 1.0)
            risk_level = self._score_to_level(risk_score)

            if findings:
                status = "suspicious" if risk_score > 0.3 else "clean"
            else:
                status = "clean"

            return PluginResult(
                plugin_name=self.metadata.name,
                plugin_version=self.metadata.version,
                status=status,
                risk_score=risk_score,
                risk_level=risk_level,
                findings=findings,
                details={
                    "filename": filename,
                    "extension": ext,
                    "file_size": file_size,
                    "detected_type": detected_type,
                    "detected_description": detected_desc,
                    "magic_header": header[:8].hex(),
                },
            )

        except Exception as e:
            self._total_errors += 1
            return PluginResult(
                plugin_name=self.metadata.name,
                plugin_version=self.metadata.version,
                status="error",
                error_message=str(e),
            )

    def _score_to_level(self, score: float) -> str:
        if score >= 0.8:
            return "critical"
        elif score >= 0.6:
            return "high"
        elif score >= 0.4:
            return "medium"
        elif score >= 0.2:
            return "low"
        return "safe"


# ======================== 熵分析插件 ========================

class EntropyAnalyzerPlugin(BasePlugin):
    """熵分析插件

    通过香农熵检测加壳、加密和混淆文件。
    """

    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="entropy_analyzer",
            version="1.0.0",
            author="Safeguard Team",
            description="熵分析引擎 - 检测加壳、加密和混淆",
            plugin_type=PluginType.ANALYZER,
        )

    def scan(self, target: str, **kwargs) -> PluginResult:
        if not os.path.isfile(target):
            return PluginResult(
                plugin_name=self.metadata.name,
                plugin_version=self.metadata.version,
                status="error",
                error_message=f"文件不存在: {target}",
            )

        self._total_scans += 1
        findings = []
        risk_score = 0.0

        try:
            with open(target, "rb") as f:
                data = f.read()

            if not data:
                return PluginResult(
                    plugin_name=self.metadata.name,
                    plugin_version=self.metadata.version,
                    status="clean",
                    risk_score=0.0,
                    risk_level="safe",
                    details={"message": "空文件"},
                )

            # 计算全局熵
            global_entropy = self._compute_entropy(data)

            # 分块熵分析
            block_size = 256
            blocks = [data[i:i + block_size] for i in range(0, len(data), block_size)]
            block_entropies = [self._compute_entropy(b) for b in blocks if b]

            # 统计高熵块
            high_entropy_count = sum(1 for e in block_entropies if e > 7.0)
            high_entropy_ratio = high_entropy_count / len(block_entropies) if block_entropies else 0.0

            # 检测加壳
            packer_signatures = {
                "UPX": b"UPX",
                "UPX0": b"UPX0",
                "UPX1": b"UPX1",
                "ASPACK": b"aspack",
                "Themida": b"Themida",
                "VMProtect": b"VMProtect",
                "MPRESS": b"MPRESS",
                "Enigma": b"Enigma",
                "PESpin": b"PESpin",
                "Armadillo": b"Armadillo",
            }
            detected_packers = []
            for name, sig in packer_signatures.items():
                if sig in data:
                    detected_packers.append(name)

            # 风险评估
            if global_entropy > 7.5:
                findings.append({
                    "type": "very_high_entropy",
                    "severity": "high",
                    "message": f"文件熵值极高 ({global_entropy:.2f})，可能包含加密数据",
                    "entropy": global_entropy,
                })
                risk_score = max(risk_score, 0.8)
            elif global_entropy > 7.0:
                findings.append({
                    "type": "high_entropy",
                    "severity": "medium",
                    "message": f"文件熵值较高 ({global_entropy:.2f})，可能包含压缩或加密数据",
                    "entropy": global_entropy,
                })
                risk_score = max(risk_score, 0.5)
            elif global_entropy < 1.0:
                findings.append({
                    "type": "low_entropy",
                    "severity": "low",
                    "message": f"文件熵值极低 ({global_entropy:.2f})，可能被填充或格式单一",
                    "entropy": global_entropy,
                })
                risk_score = max(risk_score, 0.2)

            if high_entropy_ratio > 0.5:
                findings.append({
                    "type": "high_entropy_ratio",
                    "severity": "medium",
                    "message": f"高熵块比例 {high_entropy_ratio:.1%}，可能存在加密数据",
                    "ratio": high_entropy_ratio,
                })
                risk_score = max(risk_score, 0.6)

            if detected_packers:
                findings.append({
                    "type": "packer_detected",
                    "severity": "high",
                    "message": f"检测到加壳工具: {', '.join(detected_packers)}",
                    "packers": detected_packers,
                })
                risk_score = max(risk_score, 0.7)

            risk_score = min(risk_score, 1.0)
            risk_level = self._score_to_level(risk_score)

            return PluginResult(
                plugin_name=self.metadata.name,
                plugin_version=self.metadata.version,
                status="suspicious" if findings else "clean",
                risk_score=risk_score,
                risk_level=risk_level,
                findings=findings,
                details={
                    "global_entropy": global_entropy,
                    "high_entropy_ratio": high_entropy_ratio,
                    "total_blocks": len(block_entropies),
                    "high_entropy_blocks": high_entropy_count,
                    "detected_packers": detected_packers,
                    "block_entropy_stats": {
                        "min": min(block_entropies) if block_entropies else 0,
                        "max": max(block_entropies) if block_entropies else 0,
                        "avg": sum(block_entropies) / len(block_entropies) if block_entropies else 0,
                    },
                },
            )

        except Exception as e:
            self._total_errors += 1
            return PluginResult(
                plugin_name=self.metadata.name,
                plugin_version=self.metadata.version,
                status="error",
                error_message=str(e),
            )

    def _compute_entropy(self, data: bytes) -> float:
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        for i in range(256):
            count = data.count(i)
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        return round(entropy, 4)

    def _score_to_level(self, score: float) -> str:
        if score >= 0.8:
            return "critical"
        elif score >= 0.6:
            return "high"
        elif score >= 0.4:
            return "medium"
        elif score >= 0.2:
            return "low"
        return "safe"


# ======================== 哈希查询插件 ========================

class HashLookupPlugin(BasePlugin):
    """哈希查询插件

    查询文件哈希在黑名单/白名单数据库中的记录。
    """

    # 内置已知恶意软件哈希前缀 (示例)
    BUILTIN_MALICIOUS_PREFIXES = [
        "e1111", "f2222", "a3333", "b4444", "c5555",
        "d6666", "e7777", "f8888", "a9999", "b0000",
    ]

    # 内置可信软件哈希前缀 (示例)
    BUILTIN_TRUSTED_PREFIXES = [
        "47D0E", "A1B2C", "12345", "FFFFF",
    ]

    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="hash_lookup",
            version="1.0.0",
            author="Safeguard Team",
            description="哈希查询 - 黑名单/白名单/信誉数据库查询",
            plugin_type=PluginType.SCANNER,
        )

    def __init__(self, config: Optional[dict] = None):
        super().__init__(config)
        self._malicious_hashes: set[str] = set(self.BUILTIN_MALICIOUS_PREFIXES)
        self._trusted_hashes: set[str] = set(self.BUILTIN_TRUSTED_PREFIXES)
        self._db_path = self.get_config("hash_db_path", "")

    def initialize(self) -> bool:
        """初始化哈希数据库"""
        if self._db_path and os.path.isfile(self._db_path):
            try:
                with open(self._db_path) as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            if line.startswith("!"):
                                self._malicious_hashes.add(line[1:].lower())
                            else:
                                self._trusted_hashes.add(line.lower())
            except Exception:
                pass
        return True

    def scan(self, target: str, **kwargs) -> PluginResult:
        if not os.path.isfile(target):
            return PluginResult(
                plugin_name=self.metadata.name,
                plugin_version=self.metadata.version,
                status="error",
                error_message=f"文件不存在: {target}",
            )

        self._total_scans += 1

        try:
            # 计算 SHA-256
            sha256 = hashlib.sha256()
            with open(target, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    sha256.update(chunk)
            file_hash = sha256.hexdigest().lower()

            # 计算 MD5
            md5 = hashlib.md5()
            with open(target, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    md5.update(chunk)
            md5_hash = md5.hexdigest().lower()

            # 查询信誉
            hash_prefix = file_hash[:5].upper()
            status = "unknown"
            risk_score = 0.0
            findings = []
            match_type = None

            if hash_prefix in self._malicious_hashes:
                status = "malicious"
                risk_score = 1.0
                match_type = "malicious"
                findings.append({
                    "type": "malicious_hash",
                    "severity": "critical",
                    "message": "文件哈希匹配已知恶意软件数据库",
                    "hash_prefix": hash_prefix,
                })
            elif hash_prefix in self._trusted_hashes:
                status = "trusted"
                risk_score = 0.0
                match_type = "trusted"
                findings.append({
                    "type": "trusted_hash",
                    "severity": "info",
                    "message": "文件哈希在可信白名单中",
                    "hash_prefix": hash_prefix,
                })

            return PluginResult(
                plugin_name=self.metadata.name,
                plugin_version=self.metadata.version,
                status=status,
                risk_score=risk_score,
                risk_level="critical" if status == "malicious" else "safe",
                findings=findings,
                details={
                    "sha256": file_hash,
                    "md5": md5_hash,
                    "hash_prefix": hash_prefix,
                    "match_type": match_type,
                    "database_size": len(self._malicious_hashes) + len(self._trusted_hashes),
                    "malicious_count": len(self._malicious_hashes),
                    "trusted_count": len(self._trusted_hashes),
                },
            )

        except Exception as e:
            self._total_errors += 1
            return PluginResult(
                plugin_name=self.metadata.name,
                plugin_version=self.metadata.version,
                status="error",
                error_message=str(e),
            )