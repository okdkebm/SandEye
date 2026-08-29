//! 类型定义模块
//! 共享类型定义，统一管理

use serde::{Deserialize, Serialize};

/// 风险等级
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, PartialOrd)]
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

impl std::fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RiskLevel::Safe => write!(f, "safe"),
            RiskLevel::Low => write!(f, "low"),
            RiskLevel::Medium => write!(f, "medium"),
            RiskLevel::High => write!(f, "high"),
            RiskLevel::Critical => write!(f, "critical"),
        }
    }
}

/// 扫描状态
#[derive(Debug, Clone, Serialize, Deserialize)]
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

impl std::fmt::Display for ScanStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanStatus::Pass => write!(f, "pass"),
            ScanStatus::Clean => write!(f, "clean"),
            ScanStatus::Warning => write!(f, "warning"),
            ScanStatus::Fail => write!(f, "fail"),
            ScanStatus::Error => write!(f, "error"),
        }
    }
}