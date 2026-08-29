//! 配置管理模块
//!
//! 统一的配置加载和管理，支持 YAML 配置文件和环境变量覆盖。
//! 对标 360 的配置中心，提供灵活的检测策略配置。

use std::path::Path;

/// Safeguard 核心配置
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SafeguardConfig {
    /// 扫描配置
    pub scan: ScanConfig,
    /// 引擎配置
    pub engines: EngineConfig,
    /// 指纹库配置
    pub fingerprint: FingerprintConfig,
    /// 日志配置
    pub logging: LoggingConfig,
    /// 资源限制
    pub resources: ResourceConfig,
    /// 网络配置
    pub network: NetworkConfig,
    /// 报告配置
    pub reporting: ReportingConfig,
}

/// 扫描配置
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScanConfig {
    /// 最大文件大小 (字节), 0=无限制
    pub max_file_size: u64,
    /// 扫描超时 (秒)
    pub scan_timeout: u64,
    /// 启用目录递归扫描
    pub recursive: bool,
    /// 最大递归深度
    pub max_depth: u32,
    /// 并发扫描数
    pub concurrency: u32,
    /// 排除的文件模式
    pub exclude_patterns: Vec<String>,
    /// 包含的文件模式
    pub include_patterns: Vec<String>,
    /// 是否扫描归档内文件
    pub scan_archives: bool,
    /// 归档扫描最大大小
    pub max_archive_size: u64,
}

/// 引擎配置
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EngineConfig {
    /// 启用哈希校验
    pub hash_verification: bool,
    /// 启用熵分析
    pub entropy_analysis: bool,
    /// 启用启发式分析
    pub heuristics: bool,
    /// 启用指纹库查询
    pub fingerprint_db: bool,
    /// 启用高级 PE 分析
    pub pe_advanced: bool,
    /// 启用 YARA 扫描
    pub yara_scanning: bool,
    /// 启用签名验证
    pub signature_verification: bool,
    /// YARA 规则路径
    pub yara_rules_path: Option<String>,
    /// 启用机器学习引擎
    pub ml_engine: bool,
    /// ML 模型路径
    pub ml_model_path: Option<String>,
}

/// 指纹库配置
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FingerprintConfig {
    /// 指纹库路径
    pub db_path: Option<String>,
    /// 自动更新指纹库
    pub auto_update: bool,
    /// 更新间隔 (小时)
    pub update_interval: u32,
    /// 更新 URL
    pub update_url: Option<String>,
    /// 使用内置黑名单
    pub use_builtin_blacklist: bool,
}

/// 日志配置
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LoggingConfig {
    /// 日志级别 (error, warn, info, debug, trace)
    pub level: String,
    /// 日志文件路径
    pub file_path: Option<String>,
    /// 日志文件最大大小 (MB)
    pub max_file_size: u32,
    /// 日志保留天数
    pub retention_days: u32,
    /// 是否记录扫描详情
    pub log_scan_details: bool,
}

/// 资源限制配置
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ResourceConfig {
    /// 最大内存使用 (MB)
    pub max_memory_mb: u64,
    /// CPU 使用限制 (百分比)
    pub max_cpu_percent: u32,
    /// 临时文件目录
    pub temp_dir: Option<String>,
    /// 是否在扫描后清理临时文件
    pub cleanup_temp: bool,
}

/// 网络配置
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NetworkConfig {
    /// 代理服务器
    pub proxy: Option<String>,
    /// 连接超时 (秒)
    pub connect_timeout: u64,
    /// 读取超时 (秒)
    pub read_timeout: u64,
    /// DNS 超时 (秒)
    pub dns_timeout: u64,
    /// 最大重试次数
    pub max_retries: u32,
}

/// 报告配置
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ReportingConfig {
    /// 报告格式 (json, html, text)
    pub format: String,
    /// 输出目录
    pub output_dir: Option<String>,
    /// 详细报告
    pub verbose: bool,
    /// 包含原始数据
    pub include_raw: bool,
    /// 生成摘要
    pub generate_summary: bool,
}

impl Default for SafeguardConfig {
    fn default() -> Self {
        Self {
            scan: ScanConfig::default(),
            engines: EngineConfig::default(),
            fingerprint: FingerprintConfig::default(),
            logging: LoggingConfig::default(),
            resources: ResourceConfig::default(),
            network: NetworkConfig::default(),
            reporting: ReportingConfig::default(),
        }
    }
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_size: 500 * 1024 * 1024, // 500MB
            scan_timeout: 120,
            recursive: true,
            max_depth: 10,
            concurrency: 4,
            exclude_patterns: vec![".git".into(), "node_modules".into(), "__pycache__".into()],
            include_patterns: vec![],
            scan_archives: true,
            max_archive_size: 200 * 1024 * 1024, // 200MB
        }
    }
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            hash_verification: true,
            entropy_analysis: true,
            heuristics: true,
            fingerprint_db: true,
            pe_advanced: true,
            yara_scanning: true,
            signature_verification: true,
            yara_rules_path: None,
            ml_engine: false,
            ml_model_path: None,
        }
    }
}

impl Default for FingerprintConfig {
    fn default() -> Self {
        Self {
            db_path: Some("fingerprint_db.json".into()),
            auto_update: true,
            update_interval: 24,
            update_url: None,
            use_builtin_blacklist: true,
        }
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            file_path: None,
            max_file_size: 10,
            retention_days: 7,
            log_scan_details: true,
        }
    }
}

impl Default for ResourceConfig {
    fn default() -> Self {
        Self {
            max_memory_mb: 1024,
            max_cpu_percent: 80,
            temp_dir: None,
            cleanup_temp: true,
        }
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            proxy: None,
            connect_timeout: 10,
            read_timeout: 30,
            dns_timeout: 5,
            max_retries: 3,
        }
    }
}

impl Default for ReportingConfig {
    fn default() -> Self {
        Self {
            format: "json".into(),
            output_dir: None,
            verbose: false,
            include_raw: false,
            generate_summary: true,
        }
    }
}

impl SafeguardConfig {
    /// 从 YAML 文件加载配置
    pub fn from_file(path: &Path) -> Result<Self, crate::error::SafeguardError> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| crate::error::SafeguardError::IoError(e))?;

        let config: SafeguardConfig = serde_yaml::from_str(&content)
            .map_err(|e| crate::error::SafeguardError::Other(
                format!("配置解析失败: {}", e)
            ))?;

        Ok(config)
    }

    /// 加载配置，如果文件不存在则使用默认配置
    pub fn load_or_default(path: Option<&Path>) -> Self {
        if let Some(p) = path {
            if p.exists() {
                if let Ok(config) = Self::from_file(p) {
                    return config;
                }
            }
        }
        Self::default()
    }

    /// 从环境变量覆盖配置
    pub fn apply_env_overrides(&mut self) {
        use std::env;

        // 扫描配置
        if let Ok(val) = env::var("SAFEGUARD_MAX_FILE_SIZE") {
            if let Ok(size) = val.parse::<u64>() {
                self.scan.max_file_size = size;
            }
        }
        if let Ok(val) = env::var("SAFEGUARD_SCAN_TIMEOUT") {
            if let Ok(timeout) = val.parse::<u64>() {
                self.scan.scan_timeout = timeout;
            }
        }
        if let Ok(val) = env::var("SAFEGUARD_CONCURRENCY") {
            if let Ok(c) = val.parse::<u32>() {
                self.scan.concurrency = c;
            }
        }

        // 引擎配置
        if let Ok(val) = env::var("SAFEGUARD_YARA_RULES") {
            self.engines.yara_rules_path = Some(val);
        }
        if let Ok(val) = env::var("SAFEGUARD_ML_MODEL") {
            self.engines.ml_model_path = Some(val);
        }

        // 指纹库
        if let Ok(val) = env::var("SAFEGUARD_FINGERPRINT_DB") {
            self.fingerprint.db_path = Some(val);
        }
        if let Ok(val) = env::var("SAFEGUARD_FINGERPRINT_UPDATE_URL") {
            self.fingerprint.update_url = Some(val);
        }

        // 日志
        if let Ok(val) = env::var("SAFEGUARD_LOG_LEVEL") {
            self.logging.level = val;
        }
        if let Ok(val) = env::var("SAFEGUARD_LOG_FILE") {
            self.logging.file_path = Some(val);
        }

        // 网络
        if let Ok(val) = env::var("SAFEGUARD_PROXY") {
            self.network.proxy = Some(val);
        }

        // 报告
        if let Ok(val) = env::var("SAFEGUARD_REPORT_FORMAT") {
            self.reporting.format = val;
        }
        if let Ok(val) = env::var("SAFEGUARD_OUTPUT_DIR") {
            self.reporting.output_dir = Some(val);
        }
    }

    /// 生成默认配置文件内容
    pub fn generate_default_yaml() -> String {
        r#"# Safeguard 安全扫描引擎配置
# 此文件使用 YAML 格式，支持环境变量覆盖

# 扫描配置
scan:
  max_file_size: 524288000  # 500MB
  scan_timeout: 120         # 秒
  recursive: true
  max_depth: 10
  concurrency: 4
  exclude_patterns:
    - ".git"
    - "node_modules"
    - "__pycache__"
  scan_archives: true
  max_archive_size: 209715200  # 200MB

# 引擎配置
engines:
  hash_verification: true
  entropy_analysis: true
  heuristics: true
  fingerprint_db: true
  pe_advanced: true
  yara_scanning: true
  signature_verification: true
  ml_engine: false

# 指纹库配置
fingerprint:
  db_path: "fingerprint_db.json"
  auto_update: true
  update_interval: 24  # 小时
  use_builtin_blacklist: true

# 日志配置
logging:
  level: "info"  # error, warn, info, debug, trace
  max_file_size: 10  # MB
  retention_days: 7
  log_scan_details: true

# 资源限制
resources:
  max_memory_mb: 1024
  max_cpu_percent: 80
  cleanup_temp: true

# 网络配置
network:
  connect_timeout: 10
  read_timeout: 30
  dns_timeout: 5
  max_retries: 3

# 报告配置
reporting:
  format: "json"  # json, html, text
  verbose: false
  include_raw: false
  generate_summary: true
"#.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = SafeguardConfig::default();
        assert!(config.scan.max_file_size > 0);
        assert_eq!(config.engines.hash_verification, true);
        assert_eq!(config.logging.level, "info");
    }

    #[test]
    fn test_generate_yaml() {
        let yaml = SafeguardConfig::generate_default_yaml();
        assert!(yaml.contains("max_file_size"));
        assert!(yaml.contains("hash_verification"));
    }

    #[test]
    fn test_load_from_file() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        let yaml = SafeguardConfig::generate_default_yaml();
        writeln!(tmp, "{}", yaml).unwrap();
        let config = SafeguardConfig::from_file(tmp.path());
        assert!(config.is_ok());
    }

    #[test]
    fn test_load_or_default_non_existent() {
        let config = SafeguardConfig::load_or_default(Some(Path::new("nonexistent_config.yaml")));
        // 应该返回默认配置
        assert_eq!(config.scan.concurrency, 4);
    }
}

#[cfg(test)]
extern crate tempfile;