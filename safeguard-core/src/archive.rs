//! 归档文件分析模块
//!
//! 支持 ZIP, TAR, GZIP, BZ2 等格式的解析和安全分析。
//! 检测路径穿越、超大文件、符号链接等安全风险。

use crate::error::SafeguardError;
use std::path::Path;

/// 归档分析结果
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ArchiveAnalysisResult {
    pub format: String,
    pub file_count: u32,
    pub total_size: u64,
    pub compression_ratio: f64,
    pub suspicious_files: u32,
    pub suspicious_entries: Vec<ArchiveEntry>,
    pub entries: Vec<ArchiveEntry>,
}

/// 归档条目信息
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ArchiveEntry {
    pub path: String,
    pub size: u64,
    pub compressed_size: u64,
    pub is_directory: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 分析归档文件
pub fn analyze(path: &Path) -> Result<ArchiveAnalysisResult, SafeguardError> {
    let data = std::fs::read(path)
        .map_err(|e| SafeguardError::IoError(e))?;

    let file_size = data.len() as u64;

    // 检测文件魔数并尝试解析
    if is_zip(&data) {
        analyze_zip(&data, file_size, path)
    } else if is_gzip(&data) {
        analyze_gzip(&data, file_size, path)
    } else if is_tar(&data) {
        analyze_tar(&data, file_size, path)
    } else {
        Err(SafeguardError::UnsupportedFormat("不支持的归档格式".into()))
    }
}

fn is_zip(data: &[u8]) -> bool {
    data.len() >= 4 && data[0] == 0x50 && data[1] == 0x4B && data[2] == 0x03 && data[3] == 0x04
}

fn is_gzip(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0x1F && data[1] == 0x8B
}

fn is_tar(data: &[u8]) -> bool {
    // TAR 文件没有固定的魔数，但通常以文件名开头
    // 检查是否有常见的 TAR 块结构
    data.len() >= 512 && (data[257] == 0x75 || data[257] == 0x00) // ustar 或旧格式
}

/// 分析 ZIP 文件
fn analyze_zip(data: &[u8], file_size: u64, _path: &Path) -> Result<ArchiveAnalysisResult, SafeguardError> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(data))
        .map_err(|e| SafeguardError::ArchiveError(e.to_string()))?;

    let mut entries = Vec::new();
    let mut suspicious_entries = Vec::new();
    let mut total_original_size: u64 = 0;
    let mut suspicious_count = 0;

    for i in 0..archive.len() {
        let file = archive.by_index(i)
            .map_err(|e| SafeguardError::ArchiveError(e.to_string()))?;

        let entry_path = file.name().to_string();
        let is_dir = file.is_dir();
        let compressed_size = file.compressed_size() as u64;
        let original_size = file.size();

        total_original_size += original_size;

        let mut entry = ArchiveEntry {
            path: entry_path.clone(),
            size: original_size,
            compressed_size,
            is_directory: is_dir,
            reason: None,
        };

        // 安全检查：路径穿越
        if entry_path.contains("..") || entry_path.contains("/../") || entry_path.contains("\\..\\") {
            suspicious_count += 1;
            entry.reason = Some("路径穿越攻击".into());
            suspicious_entries.push(entry.clone());
        }

        // 安全检查：超大文件 (zip bomb 检测)
        if file_size > 0 && original_size > file_size * 100 && original_size > 10_000_000 {
            suspicious_count += 1;
            entry.reason = Some(format!("压缩比异常 ({:.1}x), 可能为 zip bomb",
                original_size as f64 / file_size as f64));
            suspicious_entries.push(entry.clone());
        }

        // 安全检查：可执行文件
        let lower_path = entry_path.to_lowercase();
        if lower_path.ends_with(".exe") || lower_path.ends_with(".dll") ||
           lower_path.ends_with(".so") || lower_path.ends_with(".dylib") ||
           lower_path.ends_with(".sh") || lower_path.ends_with(".bat") ||
           lower_path.ends_with(".ps1") || lower_path.ends_with(".vbs") {
            entry.reason = Some("包含可执行/脚本文件".into());
            suspicious_entries.push(entry.clone());
        }

        entries.push(entry);
    }

    let compression_ratio = if file_size > 0 {
        total_original_size as f64 / file_size as f64
    } else {
        1.0
    };

    Ok(ArchiveAnalysisResult {
        format: "ZIP".into(),
        file_count: entries.len() as u32,
        total_size: total_original_size,
        compression_ratio,
        suspicious_files: suspicious_count,
        suspicious_entries,
        entries,
    })
}

/// 分析 GZIP 文件
fn analyze_gzip(data: &[u8], file_size: u64, _path: &Path) -> Result<ArchiveAnalysisResult, SafeguardError> {
    use flate2::read::GzDecoder;
    use std::io::Read;

    let mut decoder = GzDecoder::new(&data[..]);
    let mut decompressed = Vec::new();
    decoder.read_to_end(&mut decompressed)
        .map_err(|e| SafeguardError::ArchiveError(e.to_string()))?;

    let decompressed_size = decompressed.len() as u64;
    let compression_ratio = if file_size > 0 {
        decompressed_size as f64 / file_size as f64
    } else {
        1.0
    };

    // 检查是否包含 TAR 文件
    let mut entries = Vec::new();
    let mut suspicious = false;

    if decompressed_size > 0 {
        entries.push(ArchiveEntry {
            path: "(解压后内容)".into(),
            size: decompressed_size,
            compressed_size: file_size,
            is_directory: false,
            reason: None,
        });

        // 检测 zip bomb
        if decompressed_size > file_size * 100 && decompressed_size > 10_000_000 {
            suspicious = true;
        }
    }

    Ok(ArchiveAnalysisResult {
        format: "GZIP".into(),
        file_count: entries.len() as u32,
        total_size: decompressed_size,
        compression_ratio,
        suspicious_files: if suspicious { 1 } else { 0 },
        suspicious_entries: if suspicious {
            vec![ArchiveEntry {
                path: "(解压后内容)".into(),
                size: decompressed_size,
                compressed_size: file_size,
                is_directory: false,
                reason: Some("压缩比异常".into()),
            }]
        } else {
            Vec::new()
        },
        entries,
    })
}

/// 分析 TAR 文件
fn analyze_tar(data: &[u8], _file_size: u64, _path: &Path) -> Result<ArchiveAnalysisResult, SafeguardError> {
    let mut archive = tar::Archive::new(data);
    let mut entries = Vec::new();
    let mut suspicious_entries = Vec::new();
    let mut total_size: u64 = 0;
    let mut suspicious_count = 0;

    for entry in archive.entries()
        .map_err(|e| SafeguardError::ArchiveError(e.to_string()))? {
        let entry = entry
            .map_err(|e| SafeguardError::ArchiveError(e.to_string()))?;

        let path = entry.path()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| "<unknown>".to_string());
        let size = entry.size();
        let is_dir = entry.header().entry_type().is_dir();

        total_size += size;

        let mut entry_info = ArchiveEntry {
            path: path.clone(),
            size,
            compressed_size: 0,
            is_directory: is_dir,
            reason: None,
        };

        // 安全检查：路径穿越
        if path.contains("..") {
            suspicious_count += 1;
            entry_info.reason = Some("路径穿越攻击".into());
            suspicious_entries.push(entry_info.clone());
        }

        // 安全检查：符号链接
        if entry.header().entry_type().is_symlink() || entry.header().entry_type().is_link() {
            suspicious_count += 1;
            entry_info.reason = Some("包含符号链接".into());
            suspicious_entries.push(entry_info.clone());
        }

        entries.push(entry_info);
    }

    Ok(ArchiveAnalysisResult {
        format: "TAR".into(),
        file_count: entries.len() as u32,
        total_size,
        compression_ratio: 1.0,
        suspicious_files: suspicious_count,
        suspicious_entries,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_zip() {
        assert!(is_zip(&[0x50, 0x4B, 0x03, 0x04, 0x00, 0x00]));
        assert!(!is_zip(&[0x00, 0x00, 0x00, 0x00]));
    }

    #[test]
    fn test_is_gzip() {
        assert!(is_gzip(&[0x1F, 0x8B, 0x08, 0x00]));
        assert!(!is_gzip(&[0x00, 0x00]));
    }

    #[test]
    fn test_analyze_non_archive() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        writeln!(tmp, "plain text file").unwrap();
        let result = analyze(tmp.path());
        assert!(result.is_err());
    }
}

#[cfg(test)]
extern crate tempfile;