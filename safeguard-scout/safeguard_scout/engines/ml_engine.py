"""
机器学习安全检测引擎

基于静态特征的轻量级机器学习检测模型。
对文件进行恶意软件分类，支持多种特征提取和分类器。

对标 360 的 QVM 人工智能引擎 (简化版)
"""

import hashlib
import os
import json
import math
import re
from typing import Optional
from dataclasses import dataclass, field, asdict


# ======================== 数据模型 ========================

@dataclass
class MLEngineResult:
    """ML 引擎检测结果"""
    status: str
    risk_score: float  # 0.0 - 1.0
    risk_level: str  # safe, low, medium, high, critical
    confidence: float  # 0.0 - 1.0
    predictions: list[dict] = field(default_factory=list)
    features: dict = field(default_factory=dict)
    model_name: str = "heuristic_ml_v1"
    message: str = ""


@dataclass
class FileFeature:
    """文件特征向量"""
    # 文件基本特征
    file_size: int = 0
    file_entropy: float = 0.0
    file_type: str = ""

    # 字符串特征
    total_strings: int = 0
    suspicious_strings: int = 0
    url_count: int = 0
    ip_count: int = 0
    registry_count: int = 0
    api_count: int = 0

    # 熵特征
    high_entropy_ratio: float = 0.0
    section_count: int = 0

    # PE 特征
    has_digital_signature: bool = False
    has_tls_callbacks: bool = False
    has_writable_executable: bool = False
    import_count: int = 0
    suspicious_import_count: int = 0
    dll_count: int = 0

    # 可执行特征
    is_executable: bool = False
    is_archive: bool = False
    is_document: bool = False

    # 混淆特征
    obfuscated_strings: int = 0
    packed_indicators: int = 0
    base64_strings: int = 0


# ======================== 特征提取 ========================

class FeatureExtractor:
    """文件特征提取器"""

    SUSPICIOUS_API_PATTERNS = [
        r"CreateRemoteThread", r"VirtualAllocEx", r"WriteProcessMemory",
        r"WinExec", r"ShellExecute", r"URLDownloadToFile",
        r"IsDebuggerPresent", r"NtQueryInformationProcess",
        r"GetAsyncKeyState", r"SetWindowsHookEx",
        r"CryptEncrypt", r"CryptDecrypt",
        r"RegSetValue", r"CreateService",
        r"OpenProcess", r"ReadProcessMemory",
        r"MiniDumpWriteDump", r"NtCreateThreadEx",
        r"QueueUserAPC", r"SetThreadContext",
    ]

    SUSPICIOUS_STRINGS_PATTERNS = [
        r"stratum", r"ethash", r"minerd", r"xmrig",
        r"ransom", r"encrypt", r"decrypt",
        r"backdoor", r"trojan", r"rat\b", r"njrat",
        r"keylogger", r"keylog",
        r"reverse shell", r"bind shell",
        r"bypass", r"exploit", r"payload",
        r"malware", r"virus", r"worm",
        r"antivirus", r"antivm", r"antidebug",
        r"vbox", r"vmware", r"vmtools",
        r"sandbox", r"sandboxie",
    ]

    URL_PATTERN = re.compile(r'https?://[^\s<>"\'{}|\\^`\[\]]+')
    IP_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    REGISTRY_PATTERN = re.compile(r'[A-Za-z]+\\[A-Za-z]+\\[A-Za-z]+\\[A-Za-z]+')
    BASE64_PATTERN = re.compile(r'[A-Za-z0-9+/]{40,}={0,2}')

    def extract(self, file_path: str) -> Optional[FileFeature]:
        """从文件提取特征"""
        try:
            with open(file_path, "rb") as f:
                data = f.read()
        except (IOError, OSError) as e:
            return None

        if not data:
            return None

        feature = FileFeature()
        feature.file_size = len(data)
        feature.file_entropy = self._compute_entropy(data)

        # 提取字符串
        strings = self._extract_strings(data)
        feature.total_strings = len(strings)

        # 分析字符串内容
        text_data = " ".join(strings).lower()

        # 检测可疑字符串
        for pattern in self.SUSPICIOUS_STRINGS_PATTERNS:
            if re.search(pattern, text_data, re.IGNORECASE):
                feature.suspicious_strings += 1

        # 检测 API 调用
        for pattern in self.SUSPICIOUS_API_PATTERNS:
            if re.search(pattern, text_data, re.IGNORECASE):
                feature.api_count += 1

        # 检测 URL
        feature.url_count = len(self.URL_PATTERN.findall(text_data))

        # 检测 IP 地址
        feature.ip_count = len(self.IP_PATTERN.findall(text_data))

        # 检测注册表路径
        feature.registry_count = len(self.REGISTRY_PATTERN.findall(text_data))

        # 检测 Base64 编码
        feature.base64_strings = len(self.BASE64_PATTERN.findall(text_data))

        # 检测加壳特征
        packer_signatures = [b"UPX", b"UPX0", b"UPX1", b"aspack", b"Themida",
                             b"VMProtect", b"VMP\x01", b"MPRESS", b"Enigma"]
        for sig in packer_signatures:
            if sig in data:
                feature.packed_indicators += 1

        # 检测文件类型
        if len(data) > 2:
            if data[:2] == b"MZ":
                feature.is_executable = True
                feature.file_type = "PE"
            elif data[:4] == b"\x7fELF":
                feature.is_executable = True
                feature.file_type = "ELF"
            elif data[:3] == b"\xFE\xED\xFA" or data[:3] == b"\xCA\xFE\xBA":
                feature.is_executable = True
                feature.file_type = "Mach-O"
            elif data[:4] == b"\x50\x4B\x03\x04":
                feature.is_archive = True
                feature.file_type = "ZIP"
            elif data[:2] == b"\x1F\x8B":
                feature.is_archive = True
                feature.file_type = "GZIP"

        # 计算高熵比例
        if len(data) >= 256:
            high_entropy = 0
            blocks = (len(data) + 255) // 256
            for i in range(blocks):
                block = data[i * 256:(i + 1) * 256]
                if block:
                    block_entropy = self._compute_entropy(block)
                    if block_entropy > 7.0:
                        high_entropy += 1
            feature.high_entropy_ratio = high_entropy / blocks if blocks > 0 else 0.0

        return feature

    def _compute_entropy(self, data: bytes) -> float:
        """计算香农熵"""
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

    def _extract_strings(self, data: bytes, min_length: int = 4) -> list[str]:
        """提取可打印字符串"""
        strings = []
        current = []
        for byte in data:
            if 32 <= byte <= 126 or byte in (9, 10, 13):
                current.append(chr(byte))
            else:
                if len(current) >= min_length:
                    strings.append("".join(current))
                current = []
        if len(current) >= min_length:
            strings.append("".join(current))
        return strings


# ======================== 分类器 ========================

class HeuristicClassifier:
    """启发式分类器 (基于规则的 ML 替代方案)

    模拟 ML 模型的行为，通过特征权重和阈值进行分类。
    在实际部署中，可以替换为 ONNX/TensorFlow Lite 模型。
    """

    def __init__(self):
        # 特征权重
        self.weights = {
            "file_entropy": 0.15,
            "suspicious_strings": 0.20,
            "api_count": 0.15,
            "url_count": 0.10,
            "ip_count": 0.08,
            "registry_count": 0.08,
            "packed_indicators": 0.15,
            "high_entropy_ratio": 0.05,
            "base64_strings": 0.04,
        }
        # 阈值
        self.thresholds = {
            "safe": 0.0,
            "low": 0.15,
            "medium": 0.35,
            "high": 0.60,
            "critical": 0.80,
        }

    def predict(self, feature: FileFeature) -> MLEngineResult:
        """对特征进行分类预测"""
        # 计算原始分数
        raw_scores = {
            "file_entropy": self._score_entropy(feature.file_entropy),
            "suspicious_strings": self._score_count(feature.suspicious_strings, 3, 10),
            "api_count": self._score_count(feature.api_count, 5, 15),
            "url_count": self._score_count(feature.url_count, 3, 10),
            "ip_count": self._score_count(feature.ip_count, 2, 8),
            "registry_count": self._score_count(feature.registry_count, 3, 10),
            "packed_indicators": self._score_count(feature.packed_indicators, 1, 4),
            "high_entropy_ratio": feature.high_entropy_ratio,
            "base64_strings": self._score_count(feature.base64_strings, 3, 10),
        }

        # 加权求和
        risk_score = 0.0
        contributions = {}
        for key, score in raw_scores.items():
            weight = self.weights.get(key, 0.0)
            contribution = score * weight
            risk_score += contribution
            contributions[key] = {
                "raw_score": score,
                "weight": weight,
                "contribution": round(contribution, 4),
            }

        # 可执行文件加重
        if feature.is_executable:
            risk_score = risk_score * 1.2

        # 确保在 0-1 范围内
        risk_score = min(max(risk_score, 0.0), 1.0)

        # 确定风险等级
        risk_level = "safe"
        for level, threshold in sorted(self.thresholds.items(), key=lambda x: x[1]):
            if risk_score >= threshold:
                risk_level = level

        # 计算置信度
        confidence = self._calculate_confidence(feature, risk_score)

        # 生成预测说明
        predictions = []
        if risk_score > 0.3:
            high_contributions = sorted(
                contributions.items(),
                key=lambda x: x[1]["contribution"],
                reverse=True,
            )[:3]
            for key, contrib in high_contributions:
                predictions.append({
                    "feature": key,
                    "contribution": contrib["contribution"],
                    "description": self._get_feature_description(key, feature),
                })

        return MLEngineResult(
            status="completed",
            risk_score=round(risk_score, 4),
            risk_level=risk_level,
            confidence=round(confidence, 4),
            predictions=predictions,
            features=contributions,
            message=self._generate_message(risk_level, risk_score),
        )

    def _score_entropy(self, entropy: float) -> float:
        """熵值评分"""
        if entropy <= 4.0:
            return 0.0
        elif entropy <= 6.0:
            return (entropy - 4.0) / 2.0 * 0.3
        elif entropy <= 7.0:
            return 0.3 + (entropy - 6.0) * 0.3
        elif entropy <= 7.5:
            return 0.6 + (entropy - 7.0) * 0.2
        else:
            return 0.7 + (entropy - 7.5) * 0.3

    def _score_count(self, count: int, low: int, high: int) -> float:
        """计数评分"""
        if count <= 0:
            return 0.0
        elif count <= low:
            return 0.1 + (count / low) * 0.2
        elif count <= high:
            return 0.3 + ((count - low) / (high - low)) * 0.4
        else:
            return min(0.7 + ((count - high) / high) * 0.3, 1.0)

    def _calculate_confidence(self, feature: FileFeature, risk_score: float) -> float:
        """计算置信度"""
        # 基于特征数量和质量的置信度
        confidence = 0.5

        # 特征越多置信度越高
        active_features = sum(1 for v in [
            feature.file_entropy > 4.0,
            feature.suspicious_strings > 0,
            feature.api_count > 0,
            feature.url_count > 0,
            feature.packed_indicators > 0,
            feature.high_entropy_ratio > 0.3,
        ] if v)
        confidence += active_features * 0.08

        # 极值增加置信度
        if risk_score > 0.8 or risk_score < 0.1:
            confidence += 0.1

        return min(confidence, 1.0)

    def _get_feature_description(self, key: str, feature: FileFeature) -> str:
        """获取特征说明"""
        descriptions = {
            "file_entropy": f"文件熵值 {feature.file_entropy:.2f}，可能包含加密或压缩数据",
            "suspicious_strings": f"发现 {feature.suspicious_strings} 个可疑字符串特征",
            "api_count": f"发现 {feature.api_count} 个可疑 API 调用",
            "url_count": f"发现 {feature.url_count} 个 URL 链接",
            "ip_count": f"发现 {feature.ip_count} 个 IP 地址",
            "registry_count": f"发现 {feature.registry_count} 个注册表路径",
            "packed_indicators": f"检测到 {feature.packed_indicators} 个加壳特征",
            "high_entropy_ratio": f"高熵块比例 {feature.high_entropy_ratio:.1%}",
            "base64_strings": f"发现 {feature.base64_strings} 个 Base64 编码字符串",
        }
        return descriptions.get(key, key)

    def _generate_message(self, risk_level: str, risk_score: float) -> str:
        """生成检测信息"""
        messages = {
            "safe": "未发现明显恶意特征",
            "low": "发现少量可疑特征，建议进一步检查",
            "medium": f"发现多项可疑特征 (风险评分: {risk_score:.2f})",
            "high": f"检测到高风险特征 (风险评分: {risk_score:.2f})",
            "critical": f"检测到极高风险特征，强烈建议隔离 (风险评分: {risk_score:.2f})",
        }
        return messages.get(risk_level, "未知")


# ======================== ML 引擎 ========================

class MLEngine:
    """机器学习安全检测引擎"""

    def __init__(self, model_path: Optional[str] = None):
        self.feature_extractor = FeatureExtractor()
        self.classifier = HeuristicClassifier()
        self.model_path = model_path
        self.enabled = True
        self._load_model()

    def _load_model(self):
        """加载模型 (如果有)"""
        if self.model_path and os.path.exists(self.model_path):
            try:
                with open(self.model_path) as f:
                    model_data = json.load(f)
                # 从模型文件加载权重
                if "weights" in model_data:
                    self.classifier.weights.update(model_data["weights"])
                if "thresholds" in model_data:
                    self.classifier.thresholds.update(model_data["thresholds"])
            except (json.JSONDecodeError, IOError):
                pass

    def is_available(self) -> bool:
        """检查引擎是否可用"""
        return self.enabled

    def scan_file(self, file_path: str) -> dict:
        """扫描文件"""
        if not self.enabled:
            return {"status": "skipped", "message": "ML 引擎未启用"}

        if not os.path.exists(file_path):
            return {"status": "error", "message": f"文件不存在: {file_path}"}

        # 提取特征
        feature = self.feature_extractor.extract(file_path)
        if feature is None:
            return {"status": "error", "message": "特征提取失败"}

        # 分类预测
        result = self.classifier.predict(feature)

        # 计算文件哈希
        sha256 = ""
        try:
            h = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            sha256 = h.hexdigest()
        except IOError:
            pass

        return {
            "status": "completed",
            "engine": "ml_heuristic",
            "model": result.model_name,
            "risk_score": result.risk_score,
            "risk_level": result.risk_level,
            "confidence": result.confidence,
            "predictions": result.predictions,
            "features": result.features,
            "file_hash": sha256,
            "message": result.message,
        }

    def scan_bytes(self, data: bytes, filename: str = "") -> dict:
        """扫描内存中的文件内容"""
        import tempfile
        with tempfile.NamedTemporaryFile(delete=False, suffix=f"_{filename}") as tmp:
            tmp.write(data)
            tmp_path = tmp.name

        try:
            return self.scan_file(tmp_path)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


# ======================== 测试 ========================

def test_engine():
    """测试 ML 引擎"""
    import tempfile

    engine = MLEngine()

    # 测试干净文件
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write("Hello, this is a clean test file with no suspicious content.")
        clean_path = f.name

    result = engine.scan_file(clean_path)
    print(f"Clean file result: {result['risk_level']} (score: {result['risk_score']})")
    os.unlink(clean_path)

    # 测试可疑文件
    with tempfile.NamedTemporaryFile(mode="w", suffix=".exe", delete=False) as f:
        f.write("This file contains IsDebuggerPresent CreateRemoteThread "
                "and VirtualAllocEx and WriteProcessMemory and "
                "https://evil.com/payload.exe and 192.168.1.1")
        suspicious_path = f.name

    result = engine.scan_file(suspicious_path)
    print(f"Suspicious file result: {result['risk_level']} (score: {result['risk_score']})")
    print(f"Predictions: {result['predictions']}")
    os.unlink(suspicious_path)

    return engine


if __name__ == "__main__":
    test_engine()