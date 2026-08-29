//! 错误类型定义

use std::fmt;

/// Safeguard 核心错误类型
#[derive(Debug)]
pub enum SafeguardError {
    /// IO 错误
    IoError(std::io::Error),
    /// 不支持的格式
    UnsupportedFormat(String),
    /// 归档解析错误
    ArchiveError(String),
    /// YARA 扫描错误
    YaraError(String),
    /// 签名验证错误
    SignatureError(String),
    /// 无效输入
    InvalidInput(String),
    /// 其他错误
    Other(String),
}

impl fmt::Display for SafeguardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SafeguardError::IoError(e) => write!(f, "IO 错误: {}", e),
            SafeguardError::UnsupportedFormat(s) => write!(f, "不支持的格式: {}", s),
            SafeguardError::ArchiveError(s) => write!(f, "归档解析错误: {}", s),
            SafeguardError::YaraError(s) => write!(f, "YARA 扫描错误: {}", s),
            SafeguardError::SignatureError(s) => write!(f, "签名验证错误: {}", s),
            SafeguardError::InvalidInput(s) => write!(f, "无效输入: {}", s),
            SafeguardError::Other(s) => write!(f, "错误: {}", s),
        }
    }
}

impl std::error::Error for SafeguardError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SafeguardError::IoError(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for SafeguardError {
    fn from(err: std::io::Error) -> SafeguardError {
        SafeguardError::IoError(err)
    }
}

impl From<anyhow::Error> for SafeguardError {
    fn from(err: anyhow::Error) -> SafeguardError {
        SafeguardError::Other(err.to_string())
    }
}