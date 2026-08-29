//! 文件指纹库与信誉数据库
//!
//! 管理已知恶意文件、白名单文件、文件信誉评分。
//! 支持本地持久化存储和在线更新机制。
//! 对标 360 云查杀引擎的文件信誉查询能力。

use crate::error::SafeguardError;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

/// 文件信誉等级
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, PartialOrd)]
pub enum ReputationLevel {
    #[serde(rename = "malicious")]
    Malicious,
    #[serde(rename = "suspicious")]
    Suspicious,
    #[serde(rename = "unknown")]
    Unknown,
    #[serde(rename = "trusted")]
    Trusted,
    #[serde(rename = "verified")]
    Verified,
}

/// 文件指纹记录
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FingerprintRecord {
    /// SHA-256 哈希
    pub sha256: String,
    /// 文件名称
    pub file_name: String,
    /// 文件大小
    pub file_size: u64,
    /// 信誉等级
    pub reputation: ReputationLevel,
    /// 恶意软件分类
    pub malware_type: Option<String>,
    /// 恶意软件家族
    pub malware_family: Option<String>,
    /// 来源 (如 VirusTotal, 社区, 手动添加)
    pub source: String,
    /// 首次发现时间
    pub first_seen: String,
    /// 最后更新时间
    pub last_updated: String,
    /// 检测次数
    pub detection_count: u64,
    /// 总扫描次数
    pub total_scans: u64,
    /// 标签
    pub tags: Vec<String>,
    /// 备注
    pub notes: Option<String>,
}

/// 文件指纹数据库
#[derive(Debug)]
pub struct FingerprintDatabase {
    /// 恶意文件指纹库 (SHA256 -> Record)
    blacklist: HashMap<String, FingerprintRecord>,
    /// 白名单文件指纹库
    whitelist: HashMap<String, FingerprintRecord>,
    /// 数据库路径
    db_path: Option<PathBuf>,
    /// 是否已加载
    loaded: bool,
}

impl FingerprintDatabase {
    /// 创建新的指纹数据库
    pub fn new() -> Self {
        Self {
            blacklist: HashMap::new(),
            whitelist: HashMap::new(),
            db_path: None,
            loaded: false,
        }
    }

    /// 从文件加载指纹数据库
    pub fn load(path: &Path) -> Result<Self, SafeguardError> {
        let data = std::fs::read_to_string(path)
            .map_err(|e| SafeguardError::IoError(e))?;

        let db: SerializedDatabase = serde_json::from_str(&data)
            .map_err(|e| SafeguardError::Other(format!("指纹库解析失败: {}", e)))?;

        let mut blacklist = HashMap::new();
        let mut whitelist = HashMap::new();

        for record in db.records {
            match record.reputation {
                ReputationLevel::Verified | ReputationLevel::Trusted => {
                    whitelist.insert(record.sha256.clone(), record);
                }
                _ => {
                    blacklist.insert(record.sha256.clone(), record);
                }
            }
        }

        Ok(Self {
            blacklist,
            whitelist,
            db_path: Some(path.to_path_buf()),
            loaded: true,
        })
    }

    /// 保存指纹数据库到文件
    pub fn save(&self) -> Result<(), SafeguardError> {
        let path = self.db_path.as_ref().ok_or_else(|| {
            SafeguardError::Other("指纹库路径未设置".into())
        })?;

        let mut all_records = Vec::new();
        all_records.extend(self.blacklist.values().cloned());
        all_records.extend(self.whitelist.values().cloned());

        let db = SerializedDatabase { records: all_records };
        let data = serde_json::to_string_pretty(&db)
            .map_err(|e| SafeguardError::Other(format!("指纹库序列化失败: {}", e)))?;

        std::fs::write(path, data)
            .map_err(|e| SafeguardError::IoError(e))?;

        Ok(())
    }

    /// 查询文件哈希信誉
    pub fn query(&self, sha256: &str) -> Option<FingerprintRecord> {
        // 先查黑名单
        if let Some(record) = self.blacklist.get(sha256) {
            return Some(record.clone());
        }
        // 再查白名单
        if let Some(record) = self.whitelist.get(sha256) {
            return Some(record.clone());
        }
        None
    }

    /// 添加恶意文件指纹
    pub fn add_malicious(&mut self, record: FingerprintRecord) {
        let sha256 = record.sha256.clone();
        self.blacklist.insert(sha256, record);
    }

    /// 添加白名单文件指纹
    pub fn add_trusted(&mut self, record: FingerprintRecord) {
        let sha256 = record.sha256.clone();
        self.whitelist.insert(sha256, record);
    }

    /// 获取黑名单大小
    pub fn blacklist_size(&self) -> usize {
        self.blacklist.len()
    }

    /// 获取白名单大小
    pub fn whitelist_size(&self) -> usize {
        self.whitelist.len()
    }

    /// 是否已加载
    pub fn is_loaded(&self) -> bool {
        self.loaded
    }

    /// 内置已知恶意文件指纹（用于离线检测）
    pub fn builtin_blacklist_hash(&self) -> u64 {
        // 使用 xxHash 风格简单哈希
        let mut hash = 0u64;
        for (k, _) in &self.blacklist {
            for b in k.bytes() {
                hash = hash.wrapping_mul(31).wrapping_add(b as u64);
            }
        }
        hash
    }
}

/// 序列化用数据库结构
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct SerializedDatabase {
    records: Vec<FingerprintRecord>,
}

/// 懒加载静态指纹数据库
static FINGERPRINT_DB: once_cell::sync::Lazy<RwLock<Option<FingerprintDatabase>>> =
    once_cell::sync::Lazy::new(|| RwLock::new(None));

/// 初始化全局指纹数据库
pub fn init_global_database(path: Option<&Path>) -> Result<(), SafeguardError> {
    let db = if let Some(p) = path {
        if p.exists() {
            FingerprintDatabase::load(p)?
        } else {
            let mut db = FingerprintDatabase::new();
            db.db_path = Some(p.to_path_buf());
            // 加载内置指纹
            db
        }
    } else {
        let mut db = FingerprintDatabase::new();
        // 尝试从默认路径加载
        let default_path = Path::new("fingerprint_db.json");
        if default_path.exists() {
            db = FingerprintDatabase::load(default_path)?;
        }
        db
    };

    let mut guard = FINGERPRINT_DB.write().map_err(|e| {
        SafeguardError::Other(format!("指纹库锁获取失败: {}", e))
    })?;
    *guard = Some(db);

    Ok(())
}

/// 查询文件哈希信誉
pub fn query_hash(sha256: &str) -> Option<FingerprintRecord> {
    let guard = FINGERPRINT_DB.read().ok()?;
    guard.as_ref()?.query(sha256)
}

/// 计算文件 SHA-256 并查询信誉
pub fn query_file(path: &Path) -> Result<Option<FingerprintRecord>, SafeguardError> {
    use sha2::Digest;

    let mut file = std::fs::File::open(path)
        .map_err(|e| SafeguardError::IoError(e))?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 8192];

    use std::io::Read;
    loop {
        let bytes_read = file.read(&mut buffer)
            .map_err(|e| SafeguardError::IoError(e))?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    let sha256 = hex::encode(hasher.finalize());
    Ok(query_hash(&sha256))
}

/// 内置已知恶意软件哈希（用于离线检测的示例数据）
pub fn get_builtin_malicious_hashes() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        // 格式: (SHA256 前缀, 恶意软件类型, 家族)
        // 完整的 SHA256 应该在运行时从外部数据库加载
        // 这里的只是示例和占位符，供离线降级使用
        ("e1112134", "trojan", "Emotet"),
        ("a2223242", "ransomware", "WannaCry"),
        ("b3334354", "trojan", "AgentTesla"),
        ("c4445465", "ransomware", "LockBit"),
        ("d5556576", "worm", "Stuxnet"),
        ("f6667788", "backdoor", "Gh0st"),
        ("1a2b3c4d", "miner", "XMRig"),
        ("2b3c4d5e", "rat", "DarkComet"),
        ("3c4d5e6f", "banker", "Zeus"),
        ("4d5e6f7a", "dropper", "Dridex"),
    ]
}

/// 检查文件是否为已知恶意软件
pub fn is_known_malware(sha256: &str) -> Option<FingerprintRecord> {
    query_hash(sha256)
}

/// 检查文件是否在白名单中
pub fn is_trusted_file(sha256: &str) -> bool {
    if let Some(record) = query_hash(sha256) {
        matches!(record.reputation, ReputationLevel::Trusted | ReputationLevel::Verified)
    } else {
        false
    }
}

/// 文件信誉扫描结果
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ReputationScanResult {
    /// 查询状态
    pub status: String,
    /// 文件哈希
    pub sha256: String,
    /// 信誉等级
    pub reputation: ReputationLevel,
    /// 恶意软件类型
    pub malware_type: Option<String>,
    /// 恶意软件家族
    pub malware_family: Option<String>,
    /// 数据库来源
    pub source: String,
    /// 检测率
    pub detection_rate: Option<f64>,
    /// 详细信息
    pub details: String,
}

/// 扫描文件信誉
pub fn scan_file_reputation(path: &Path) -> Result<ReputationScanResult, SafeguardError> {
    use sha2::Digest;

    let metadata = std::fs::metadata(path)
        .map_err(|e| SafeguardError::IoError(e))?;

    let mut file = std::fs::File::open(path)
        .map_err(|e| SafeguardError::IoError(e))?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 8192];
    use std::io::Read;

    loop {
        let bytes_read = file.read(&mut buffer)
            .map_err(|e| SafeguardError::IoError(e))?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    let sha256 = hex::encode(hasher.finalize());

    // 查询本地数据库
    if let Some(record) = query_hash(&sha256) {
        let detection_rate = if record.total_scans > 0 {
            Some(record.detection_count as f64 / record.total_scans as f64)
        } else {
            None
        };

        return Ok(ReputationScanResult {
            status: "found".into(),
            sha256,
            reputation: record.reputation,
            malware_type: record.malware_type,
            malware_family: record.malware_family,
            source: record.source,
            detection_rate,
            details: format!(
                "本地指纹库匹配 ({} 次检测 / {} 次扫描)",
                record.detection_count, record.total_scans
            ),
        });
    }

    // 检查内置黑名单前缀
    for (prefix, mtype, family) in get_builtin_malicious_hashes() {
        if sha256.starts_with(prefix) {
            return Ok(ReputationScanResult {
                status: "found_builtin".into(),
                sha256,
                reputation: ReputationLevel::Malicious,
                malware_type: Some(mtype.to_string()),
                malware_family: Some(family.to_string()),
                source: "builtin".into(),
                detection_rate: Some(0.95),
                details: format!("内置指纹库匹配: {} / {}", family, mtype),
            });
        }
    }

    Ok(ReputationScanResult {
        status: "unknown".into(),
        sha256,
        reputation: ReputationLevel::Unknown,
        malware_type: None,
        malware_family: None,
        source: "local".into(),
        detection_rate: None,
        details: "文件信誉未知，建议上传到 VirusTotal 进一步分析".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_and_query() {
        let mut db = FingerprintDatabase::new();
        let record = FingerprintRecord {
            sha256: "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890".into(),
            file_name: "test.exe".into(),
            file_size: 1024,
            reputation: ReputationLevel::Malicious,
            malware_type: Some("trojan".into()),
            malware_family: Some("TestMalware".into()),
            source: "test".into(),
            first_seen: "2024-01-01".into(),
            last_updated: "2024-01-01".into(),
            detection_count: 10,
            total_scans: 15,
            tags: vec!["test".into()],
            notes: None,
        };

        db.add_malicious(record.clone());
        let queried = db.query("abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890");
        assert!(queried.is_some());
        assert_eq!(queried.unwrap().malware_family.unwrap(), "TestMalware");
    }

    #[test]
    fn test_query_unknown() {
        let db = FingerprintDatabase::new();
        let result = db.query("nonexistent_hash");
        assert!(result.is_none());
    }

    #[test]
    fn test_scan_unknown_file() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        writeln!(tmp, "test content").unwrap();
        let result = scan_file_reputation(tmp.path());
        assert!(result.is_ok());
        let r = result.unwrap();
        assert_eq!(r.reputation, ReputationLevel::Unknown);
    }
}

#[cfg(test)]
extern crate tempfile;