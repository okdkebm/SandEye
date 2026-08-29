"""
ClamAV 本地扫描引擎

通过 ClamAV 对文件进行本地病毒扫描。
需要系统安装 ClamAV (clamscan) 命令行工具。
"""

import os
import subprocess
import tempfile
from typing import Optional


class ClamAVScanner:
    """ClamAV 本地扫描器"""

    def __init__(self, clamscan_path: Optional[str] = None):
        self.clamscan_path = clamscan_path or self._find_clamscan()
        self.enabled = self.clamscan_path is not None

    def _find_clamscan(self) -> Optional[str]:
        """查找 clamscan 可执行文件"""
        common_paths = [
            "clamscan",
            "/usr/bin/clamscan",
            "/usr/local/bin/clamscan",
            "/opt/homebrew/bin/clamscan",
            "C:\\Program Files\\ClamAV\\clamscan.exe",
        ]

        for path in common_paths:
            try:
                result = subprocess.run(
                    [path, "--version"],
                    capture_output=True, text=True, timeout=5,
                )
                if result.returncode == 0:
                    return path
            except (FileNotFoundError, subprocess.TimeoutExpired):
                continue

        return None

    def is_available(self) -> bool:
        """检查 ClamAV 是否可用"""
        return self.enabled

    def scan_file(self, file_path: str) -> dict:
        """扫描单个文件"""
        if not self.enabled:
            return {"status": "skipped", "message": "ClamAV 未安装"}

        if not os.path.exists(file_path):
            return {"status": "error", "message": f"文件不存在: {file_path}"}

        try:
            result = subprocess.run(
                [self.clamscan_path, "--stdout", "--no-summary", file_path],
                capture_output=True, text=True, timeout=60,
            )

            output = result.stdout.strip()
            stderr = result.stderr.strip()

            if "FOUND" in output:
                # 解析检测结果
                lines = output.split("\n")
                detections = []
                for line in lines:
                    if "FOUND" in line:
                        parts = line.split(":")
                        if len(parts) >= 2:
                            detections.append({
                                "file": parts[0].strip(),
                                "virus": parts[1].strip().replace("FOUND", "").strip(),
                            })

                return {
                    "status": "infected",
                    "infected": True,
                    "detections": detections,
                    "message": f"发现 {len(detections)} 个威胁",
                    "raw_output": output,
                }
            elif "OK" in output:
                return {
                    "status": "clean",
                    "infected": False,
                    "message": "ClamAV 扫描未发现威胁",
                }
            else:
                return {
                    "status": "unknown",
                    "infected": False,
                    "message": f"扫描完成，输出: {output[:200]}",
                    "raw_output": output,
                }

        except subprocess.TimeoutExpired:
            return {"status": "error", "message": "扫描超时（超过 60 秒）"}
        except subprocess.CalledProcessError as e:
            return {"status": "error", "message": f"ClamAV 执行失败: {e}"}
        except Exception as e:
            return {"status": "error", "message": f"扫描异常: {e}"}

    def scan_directory(self, directory: str, recursive: bool = True) -> dict:
        """扫描目录"""
        if not self.enabled:
            return {"status": "skipped", "message": "ClamAV 未安装"}

        if not os.path.isdir(directory):
            return {"status": "error", "message": f"目录不存在: {directory}"}

        try:
            cmd = [self.clamscan_path, "--stdout", "--no-summary"]
            if recursive:
                cmd.append("--recursive")
            cmd.append(directory)

            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=300,
            )

            output = result.stdout.strip()
            infected_count = output.count("FOUND")

            return {
                "status": "completed",
                "scanned_path": directory,
                "infected_count": infected_count,
                "message": f"扫描完成，发现 {infected_count} 个威胁",
                "raw_output": output[:1000] if output else "",
            }

        except subprocess.TimeoutExpired:
            return {"status": "error", "message": "目录扫描超时（超过 300 秒）"}
        except Exception as e:
            return {"status": "error", "message": f"扫描异常: {e}"}

    def scan_bytes(self, data: bytes, filename: str = "scan") -> dict:
        """扫描内存中的文件内容"""
        if not self.enabled:
            return {"status": "skipped", "message": "ClamAV 未安装"}

        # 写入临时文件
        with tempfile.NamedTemporaryFile(delete=False, suffix=f"_{filename}") as tmp:
            tmp.write(data)
            tmp_path = tmp.name

        try:
            result = self.scan_file(tmp_path)
            return result
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass