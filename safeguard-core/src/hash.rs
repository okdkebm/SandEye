//! 哈希校验模块
//!
//! 支持 SHA-1, SHA-256, SHA-512, MD5, BLAKE3 等多种哈希算法。

use crate::error::SafeguardError;
use crate::ScanTarget;
use std::io::Read;
use std::path::Path;

/// 哈希计算结果
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HashResult {
    pub sha1: String,
    pub sha256: String,
    pub sha512: String,
    pub md5: String,
    pub blake3: String,
}

/// 获取文件的目标信息（路径、大小、SHA256）
pub fn get_target_info(path: &Path) -> Result<ScanTarget, SafeguardError> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| SafeguardError::IoError(e))?;
    let size = metadata.len();
    let hash_sha256 = compute_sha256(path)?;

    Ok(ScanTarget {
        path: path.to_string_lossy().to_string(),
        size,
        hash_sha256,
    })
}

/// 计算文件的所有哈希值
pub fn compute_hashes(path: &Path) -> Result<HashResult, SafeguardError> {
    let mut file = std::fs::File::open(path)
        .map_err(|e| SafeguardError::IoError(e))?;

    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer)
        .map_err(|e| SafeguardError::IoError(e))?;

    let sha1 = {
        use sha1::Digest;
        let mut hasher = sha1::Sha1::new();
        hasher.update(&buffer);
        hex::encode(hasher.finalize())
    };

    let sha256 = {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(&buffer);
        hex::encode(hasher.finalize())
    };

    let sha512 = {
        use sha2::Digest;
        let mut hasher = sha2::Sha512::new();
        hasher.update(&buffer);
        hex::encode(hasher.finalize())
    };

    let md5 = {
        use md5::Digest;
        let mut hasher = md5::Md5::new();
        hasher.update(&buffer);
        hex::encode(hasher.finalize())
    };

    let blake3 = {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&buffer);
        hasher.finalize().to_hex().to_string()
    };

    Ok(HashResult {
        sha1,
        sha256,
        sha512,
        md5,
        blake3,
    })
}

/// 计算文件的 SHA-256 哈希值
pub fn compute_sha256(path: &Path) -> Result<String, SafeguardError> {
    let mut file = std::fs::File::open(path)
        .map_err(|e| SafeguardError::IoError(e))?;

    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 8192];

    loop {
        let bytes_read = file.read(&mut buffer)
            .map_err(|e| SafeguardError::IoError(e))?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    Ok(hex::encode(hasher.finalize()))
}

/// 验证文件哈希是否与预期值匹配
pub fn verify_hash(path: &Path, expected_hash: &str, algorithm: &str) -> Result<bool, SafeguardError> {
    let computed = match algorithm.to_lowercase().as_str() {
        "sha256" => compute_sha256(path)?,
        "sha1" => {
            let result = compute_hashes(path)?;
            result.sha1
        }
        "sha512" => {
            let result = compute_hashes(path)?;
            result.sha512
        }
        "md5" => {
            let result = compute_hashes(path)?;
            result.md5
        }
        "blake3" => {
            let result = compute_hashes(path)?;
            result.blake3
        }
        _ => return Err(SafeguardError::InvalidInput(format!("不支持的哈希算法: {}", algorithm))),
    };

    Ok(computed.eq_ignore_ascii_case(expected_hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_compute_hashes() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp, "Hello, Safeguard!").unwrap();
        let result = compute_hashes(tmp.path()).unwrap();
        assert_eq!(result.sha256.len(), 64);
        assert_eq!(result.sha1.len(), 40);
        assert_eq!(result.md5.len(), 32);
        assert_eq!(result.blake3.len(), 64);
    }

    #[test]
    fn test_get_target_info() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp, "test content").unwrap();
        let info = get_target_info(tmp.path()).unwrap();
        assert_eq!(info.hash_sha256.len(), 64);
        assert!(info.size > 0);
    }
}

// tempfile 仅在测试时需要
#[cfg(test)]
extern crate tempfile;