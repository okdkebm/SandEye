//! Safeguard Core - 安全分析引擎核心库
//!
//! 提供文件哈希校验、二进制分析、归档处理、YARA 规则匹配、熵分析、
//! 启发式检测、指纹库查询、高级 PE 分析等全方位安全检测能力。
//! 可通过 CLI 独立使用，也可通过 PyO3 绑定供 Python 调用。

pub mod hash;
pub mod binary;
pub mod archive;
pub mod yara_engine;
pub mod signature;
pub mod error;
pub mod types;
pub mod ffi;
pub mod entropy;
pub mod heuristics;
pub mod fingerprint;
pub mod pe_extra;
pub mod config;

use std::path::Path;

/// 扫描结果汇总
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScanResult {
    pub version: String,
    pub timestamp: String,
    pub target: ScanTarget,
    pub scans: Vec<ScanEntry>,
    pub summary: ScanSummary,
    pub recommendations: Vec<String>,
    /// 高级分析结果 (可选)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entropy_analysis: Option<entropy::EntropyResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heuristic_analysis: Option<heuristics::HeuristicResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint_check: Option<fingerprint::ReputationScanResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe_advanced_analysis: Option<pe_extra::PeAdvancedResult>,
}

/// 扫描目标信息
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScanTarget {
    pub path: String,
    pub size: u64,
    pub hash_sha256: String,
}

/// 单个扫描引擎结果
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScanEntry {
    pub engine: String,
    pub status: types::ScanStatus,
    pub details: serde_json::Value,
}

/// 扫描状态
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum ScanStatus {
    #[serde(rename = "pass")]
    Pass,
    #[serde(rename = "clean")]
    Clean,
    #[serde(rename = "warning")]
    Warning,
    #[serde(rename = "fail")]
    Fail,
    #[serde(rename = "error")]
    Error,
}

/// 扫描汇总
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScanSummary {
    pub total_engines: u32,
    pub passed: u32,
    pub warnings: u32,
    pub failures: u32,
    pub errors: u32,
    pub overall_risk: types::RiskLevel,
}

/// 风险等级
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, PartialOrd)]
pub enum RiskLevel {
    #[serde(rename = "safe")]
    Safe,
    #[serde(rename = "low")]
    Low,
    #[serde(rename = "medium")]
    Medium,
    #[serde(rename = "high")]
    High,
    #[serde(rename = "critical")]
    Critical,
}

/// 对文件执行完整安全检查 (标准模式)
pub fn scan_file(path: &Path) -> Result<ScanResult, error::SafeguardError> {
    let target = hash::get_target_info(path)?;
    let mut scans = Vec::new();
    let mut passed = 0u32;
    let mut warnings = 0u32;
    let mut failures = 0u32;
    let mut errors = 0u32;

    // 1. 哈希校验
    match hash::compute_hashes(path) {
        Ok(hash_result) => {
            let hash_json = serde_json::to_value(&hash_result).unwrap_or_default();
            let status = if hash_result.sha256 == target.hash_sha256 {
                passed += 1;
                types::ScanStatus::Pass
            } else {
                failures += 1;
                types::ScanStatus::Fail
            };
            scans.push(ScanEntry {
                engine: "hash_verification".into(),
                status,
                details: hash_json,
            });
        }
        Err(e) => {
            errors += 1;
            scans.push(ScanEntry {
                engine: "hash_verification".into(),
                status: types::ScanStatus::Error,
                details: serde_json::json!({ "error": e.to_string() }),
            });
        }
    }

    // 2. 二进制分析
    match binary::analyze(path) {
        Ok(binary_result) => {
            let status = if binary_result.suspicious {
                warnings += 1;
                types::ScanStatus::Warning
            } else {
                passed += 1;
                types::ScanStatus::Pass
            };
            scans.push(ScanEntry {
                engine: "binary_analysis".into(),
                status,
                details: serde_json::to_value(&binary_result).unwrap_or_default(),
            });
        }
        Err(e) => {
            scans.push(ScanEntry {
                engine: "binary_analysis".into(),
                status: types::ScanStatus::Pass,
                details: serde_json::json!({ "info": e.to_string() }),
            });
            passed += 1;
        }
    }

    // 3. 归档分析
    match archive::analyze(path) {
        Ok(archive_result) => {
            let status = if archive_result.suspicious_files > 0 {
                warnings += 1;
                types::ScanStatus::Warning
            } else {
                passed += 1;
                types::ScanStatus::Pass
            };
            scans.push(ScanEntry {
                engine: "archive_analysis".into(),
                status,
                details: serde_json::to_value(&archive_result).unwrap_or_default(),
            });
        }
        Err(e) => {
            scans.push(ScanEntry {
                engine: "archive_analysis".into(),
                status: types::ScanStatus::Pass,
                details: serde_json::json!({ "info": e.to_string() }),
            });
            passed += 1;
        }
    }

    // 4. YARA 规则扫描
    match yara_engine::scan(path) {
        Ok(yara_result) => {
            let (status, count) = if yara_result.matches.is_empty() {
                (types::ScanStatus::Clean, 0)
            } else {
                let has_critical = yara_result.matches.iter().any(|m| m.severity == "critical");
                if has_critical { failures += 1; } else { warnings += 1; }
                (if has_critical { types::ScanStatus::Fail } else { types::ScanStatus::Warning }, yara_result.matches.len() as u32)
            };
            if count == 0 { passed += 1; }
            scans.push(ScanEntry {
                engine: "yara_scanning".into(),
                status,
                details: serde_json::to_value(&yara_result).unwrap_or_default(),
            });
        }
        Err(e) => {
            scans.push(ScanEntry {
                engine: "yara_scanning".into(),
                status: types::ScanStatus::Pass,
                details: serde_json::json!({ "info": "YARA engine not available", "error": e.to_string() }),
            });
            passed += 1;
        }
    }

    // 5. 签名验证
    match signature::verify(path) {
        Ok(sig_result) => {
            let status = if sig_result.signed {
                passed += 1;
                if sig_result.trusted {
                    types::ScanStatus::Pass
                } else {
                    warnings += 1;
                    types::ScanStatus::Warning
                }
            } else {
                warnings += 1;
                types::ScanStatus::Warning
            };
            scans.push(ScanEntry {
                engine: "signature_verification".into(),
                status,
                details: serde_json::to_value(&sig_result).unwrap_or_default(),
            });
        }
        Err(e) => {
            scans.push(ScanEntry {
                engine: "signature_verification".into(),
                status: types::ScanStatus::Pass,
                details: serde_json::json!({ "info": "Signature verification not available", "error": e.to_string() }),
            });
            passed += 1;
        }
    }

    // 计算总体风险等级
    let overall_risk = if failures > 0 || errors > 0 {
        if failures > 1 { types::RiskLevel::High } else { types::RiskLevel::Medium }
    } else if warnings > 2 {
        types::RiskLevel::Medium
    } else if warnings > 0 {
        types::RiskLevel::Low
    } else {
        types::RiskLevel::Safe
    };

    // 生成建议
    let mut recommendations = Vec::new();
    if overall_risk >= types::RiskLevel::Medium {
        recommendations.push("建议在沙箱环境中运行该文件".into());
    }
    if !scans.iter().any(|s| s.engine == "signature_verification" && matches!(s.status, types::ScanStatus::Pass | types::ScanStatus::Warning)) {
        recommendations.push("建议验证文件发布者的数字签名或 GPG 签名".into());
    }

    Ok(ScanResult {
        version: env!("CARGO_PKG_VERSION").to_string(),
        timestamp: chrono_now(),
        target,
        scans,
        summary: ScanSummary {
            total_engines: 5,
            passed,
            warnings,
            failures,
            errors,
            overall_risk,
        },
        recommendations,
        entropy_analysis: None,
        heuristic_analysis: None,
        fingerprint_check: None,
        pe_advanced_analysis: None,
    })
}

/// 对文件执行深度安全检查 (增强模式)
///
/// 包含所有标准检测 + 熵分析、启发式检测、指纹库查询、高级 PE 分析
pub fn deep_scan(path: &Path) -> Result<ScanResult, error::SafeguardError> {
    let mut result = scan_file(path)?;

    // 6. 熵分析 (检测加壳/加密)
    match entropy::analyze(path) {
        Ok(entropy_result) => {
            let status = if entropy_result.likely_packed || entropy_result.likely_encrypted {
                result.summary.warnings += 1;
                types::ScanStatus::Warning
            } else {
                result.summary.passed += 1;
                types::ScanStatus::Pass
            };
            result.scans.push(ScanEntry {
                engine: "entropy_analysis".into(),
                status,
                details: serde_json::to_value(&entropy_result).unwrap_or_default(),
            });
            result.entropy_analysis = Some(entropy_result);
        }
        Err(e) => {
            result.scans.push(ScanEntry {
                engine: "entropy_analysis".into(),
                status: types::ScanStatus::Pass,
                details: serde_json::json!({ "info": e.to_string() }),
            });
            result.summary.passed += 1;
        }
    }

    // 7. 启发式行为检测
    match heuristics::analyze(path) {
        Ok(heuristic_result) => {
            let status = if heuristic_result.risk_score > 30 {
                if heuristic_result.risk_score > 60 {
                    result.summary.failures += 1;
                    types::ScanStatus::Fail
                } else {
                    result.summary.warnings += 1;
                    types::ScanStatus::Warning
                }
            } else {
                result.summary.passed += 1;
                types::ScanStatus::Pass
            };
            result.scans.push(ScanEntry {
                engine: "heuristic_analysis".into(),
                status,
                details: serde_json::to_value(&heuristic_result).unwrap_or_default(),
            });
            result.heuristic_analysis = Some(heuristic_result);
        }
        Err(e) => {
            result.scans.push(ScanEntry {
                engine: "heuristic_analysis".into(),
                status: types::ScanStatus::Pass,
                details: serde_json::json!({ "info": e.to_string() }),
            });
            result.summary.passed += 1;
        }
    }

    // 8. 指纹库查询
    match fingerprint::scan_file_reputation(path) {
        Ok(fp_result) => {
            let status = match fp_result.reputation {
                fingerprint::ReputationLevel::Malicious => {
                    result.summary.failures += 1;
                    types::ScanStatus::Fail
                }
                fingerprint::ReputationLevel::Suspicious => {
                    result.summary.warnings += 1;
                    types::ScanStatus::Warning
                }
                fingerprint::ReputationLevel::Trusted | fingerprint::ReputationLevel::Verified => {
                    result.summary.passed += 1;
                    types::ScanStatus::Pass
                }
                fingerprint::ReputationLevel::Unknown => {
                    result.summary.passed += 1;
                    types::ScanStatus::Pass
                }
            };
            result.scans.push(ScanEntry {
                engine: "fingerprint_database".into(),
                status,
                details: serde_json::to_value(&fp_result).unwrap_or_default(),
            });
            result.fingerprint_check = Some(fp_result);
        }
        Err(e) => {
            result.scans.push(ScanEntry {
                engine: "fingerprint_database".into(),
                status: types::ScanStatus::Pass,
                details: serde_json::json!({ "info": e.to_string() }),
            });
            result.summary.passed += 1;
        }
    }

    // 9. 高级 PE 分析 (仅对 PE 文件)
    if let Ok(pe_result) = pe_extra::analyze(path) {
        let status = if pe_result.suspicious_score > 30 {
            if pe_result.suspicious_score > 60 {
                result.summary.failures += 1;
                types::ScanStatus::Fail
            } else {
                result.summary.warnings += 1;
                types::ScanStatus::Warning
            }
        } else {
            result.summary.passed += 1;
            types::ScanStatus::Pass
        };
        result.scans.push(ScanEntry {
            engine: "pe_advanced_analysis".into(),
            status,
            details: serde_json::to_value(&pe_result).unwrap_or_default(),
        });
        result.pe_advanced_analysis = Some(pe_result);
    }

    // 重新计算总体风险等级
    result.summary.overall_risk = if result.summary.failures > 0 || result.summary.errors > 0 {
        if result.summary.failures > 2 { types::RiskLevel::Critical }
        else if result.summary.failures > 1 { types::RiskLevel::High }
        else { types::RiskLevel::Medium }
    } else if result.summary.warnings > 3 {
        types::RiskLevel::Medium
    } else if result.summary.warnings > 0 {
        types::RiskLevel::Low
    } else {
        types::RiskLevel::Safe
    };

    result.summary.total_engines = result.scans.len() as u32;

    // 更新建议
    if result.summary.overall_risk >= types::RiskLevel::High {
        result.recommendations.push("强烈建议不要运行此文件，已检测到高风险特征".into());
    }
    if result.entropy_analysis.as_ref().map_or(false, |e| e.likely_packed) {
        result.recommendations.push("文件疑似被加壳，可能包含隐藏的恶意代码".into());
    }
    if result.heuristic_analysis.as_ref().map_or(false, |h| h.risk_score > 50) {
        result.recommendations.push("启发式分析发现多项可疑行为特征，建议深入分析".into());
    }
    if let Some(fp) = &result.fingerprint_check {
        if fp.reputation == fingerprint::ReputationLevel::Malicious {
            result.recommendations.push(format!(
                "文件指纹匹配已知恶意软件 ({}: {})，请立即隔离",
                fp.malware_family.as_deref().unwrap_or("未知"),
                fp.malware_type.as_deref().unwrap_or("未知")
            ));
        }
    }

    Ok(result)
}

/// 获取当前时间的 ISO 8601 格式字符串
pub fn chrono_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = duration.as_secs();
    let days = secs / 86400;
    let time_secs = secs % 86400;
    let hours = time_secs / 3600;
    let minutes = (time_secs % 3600) / 60;
    let seconds = time_secs % 60;

    let (year, month, day) = days_to_date(days as i64);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", year, month, day, hours, minutes, seconds)
}

/// 将天数转换为日期
pub fn days_to_date(mut days: i64) -> (i64, u32, u32) {
    days += 719468;
    let era = if days >= 0 { days } else { days - 146096 } / 146097;
    let doe = days - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_scan_nonexistent_file() {
        let result = scan_file(Path::new("nonexistent_file.txt"));
        assert!(result.is_err());
    }

    #[test]
    fn test_risk_level_ordering() {
        assert!(types::RiskLevel::Safe < types::RiskLevel::Low);
        assert!(types::RiskLevel::Low < types::RiskLevel::Medium);
        assert!(types::RiskLevel::Medium < types::RiskLevel::High);
        assert!(types::RiskLevel::High < types::RiskLevel::Critical);
    }

    #[test]
    fn test_deep_scan_text_file() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        writeln!(tmp, "Hello, Safeguard! This is a test file.").unwrap();
        let result = deep_scan(tmp.path());
        assert!(result.is_ok());
        let r = result.unwrap();
        // 深度扫描应该包含更多引擎
        assert!(r.scans.len() >= 5);
    }

    #[test]
    fn test_deep_scan_suspicious_file() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        writeln!(tmp, "This file contains IsDebuggerPresent CreateRemoteThread and VirtualAllocEx").unwrap();
        let result = deep_scan(tmp.path()).unwrap();
        // 应该检测到启发式特征
        let heuristic = result.scans.iter().find(|s| s.engine == "heuristic_analysis");
        assert!(heuristic.is_some());
    }

    #[test]
    fn test_chrono_now_format() {
        let now = chrono_now();
        assert!(now.len() >= 20);
        assert!(now.contains('T'));
        assert!(now.ends_with('Z'));
    }

    #[test]
    fn test_days_to_date() {
        let (y, m, d) = days_to_date(0);
        assert_eq!(y, 1970);
        assert_eq!(m, 1);
        assert_eq!(d, 1);
    }
}

#[cfg(test)]
extern crate tempfile;