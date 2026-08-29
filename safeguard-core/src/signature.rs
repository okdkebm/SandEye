//! 签名验证模块
//!
//! 支持 GPG 签名验证、代码签名证书检查等功能。
//! 检测文件是否被签名、签名是否可信。

use crate::error::SafeguardError;
use std::path::Path;

/// 签名验证结果
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SignatureResult {
    pub signed: bool,
    pub trusted: bool,
    pub signer: String,
    pub fingerprint: String,
    pub timestamp: String,
    pub signature_type: String,
    pub details: String,
}

/// 验证文件签名
pub fn verify(path: &Path) -> Result<SignatureResult, SafeguardError> {
    let data = std::fs::read(path)
        .map_err(|e| SafeguardError::IoError(e))?;

    // 检查是否为 PE 文件（Windows Authenticode 签名）
    if data.len() > 2 && data[0] == 0x4D && data[1] == 0x5A {
        return verify_pe_signature(&data, path);
    }

    // 检查是否为 Mach-O 文件（macOS 代码签名）
    if data.len() > 4 && (data[0] == 0xFE && data[1] == 0xED || data[0] == 0xCA && data[1] == 0xFE) {
        return verify_macho_signature(&data, path);
    }

    // 检查是否为 ELF 文件（通常通过 GPG 签名）
    if data.len() > 4 && data[0] == 0x7F && data[1] == 0x45 {
        return Ok(SignatureResult {
            signed: false,
            trusted: false,
            signer: "未知".into(),
            fingerprint: "".into(),
            timestamp: "".into(),
            signature_type: "ELF".into(),
            details: "ELF 文件通常使用 GPG 分离签名，请检查 .sig 或 .asc 文件".into(),
        });
    }

    // 检查是否有分离的 GPG 签名文件
    let sig_path = path.with_extension("sig");
    let asc_path = path.with_extension("asc");

    if sig_path.exists() || asc_path.exists() {
        return Ok(SignatureResult {
            signed: true,
            trusted: false,
            signer: "分离签名".into(),
            fingerprint: "".into(),
            timestamp: "".into(),
            signature_type: "GPG".into(),
            details: "找到分离的 GPG 签名文件，请使用 gpg --verify 手动验证".into(),
        });
    }

    // 检查 checksum 文件
    let checksum_extensions = ["sha256", "sha256sum", "sha512", "md5", "checksum", "hash"];
    let dir = path.parent().unwrap_or(Path::new("."));
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if checksum_extensions.iter().any(|ext| name.ends_with(ext)) {
                return Ok(SignatureResult {
                    signed: true,
                    trusted: false,
                    signer: format!("发现校验文件: {}", name),
                    fingerprint: "".into(),
                    timestamp: "".into(),
                    signature_type: "Checksum".into(),
                    details: "存在校验和文件，可使用对应工具验证".into(),
                });
            }
        }
    }

    Ok(SignatureResult {
        signed: false,
        trusted: false,
        signer: "未签名".into(),
        fingerprint: "".into(),
        timestamp: "".into(),
        signature_type: "无".into(),
        details: "文件未签名，无法验证其来源和完整性".into(),
    })
}

/// 验证 PE 文件签名 (Windows Authenticode)
fn verify_pe_signature(data: &[u8], _path: &Path) -> Result<SignatureResult, SafeguardError> {
    // 检测 PE 文件中的数字签名（Certificate Table）
    // PE 签名在 Optional Header 的 Data Directory 中
    // 简化实现：检查 PE 文件是否包含安全目录条目

    if data.len() < 0x100 {
        return Ok(SignatureResult {
            signed: false,
            trusted: false,
            signer: "未知".into(),
            fingerprint: "".into(),
            timestamp: "".into(),
            signature_type: "PE".into(),
            details: "文件过小，无法分析".into(),
        });
    }

    // PE 签名位置: DOS header 的 0x3C 偏移指向 PE header
    let pe_offset = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;

    if pe_offset + 0x18 > data.len() {
        return Ok(SignatureResult {
            signed: false,
            trusted: false,
            signer: "未知".into(),
            fingerprint: "".into(),
            timestamp: "".into(),
            signature_type: "PE".into(),
            details: "无法定位 PE 头".into(),
        });
    }

    // Optional Header 的 Data Directory 中第 4 个条目是 Certificate Table
    let magic_offset = pe_offset + 0x18;
    if magic_offset + 2 > data.len() {
        return Ok(SignatureResult {
            signed: false,
            trusted: false,
            signer: "未知".into(),
            fingerprint: "".into(),
            timestamp: "".into(),
            signature_type: "PE".into(),
            details: "无法定位 Optional Header".into(),
        });
    }

    let magic = u16::from_le_bytes([data[magic_offset], data[magic_offset + 1]]);
    let cert_table_offset = if magic == 0x10B {
        // PE32
        pe_offset + 0x98
    } else if magic == 0x20B {
        // PE32+
        pe_offset + 0xB0
    } else {
        return Ok(SignatureResult {
            signed: false,
            trusted: false,
            signer: "未知".into(),
            fingerprint: "".into(),
            timestamp: "".into(),
            signature_type: "PE".into(),
            details: "不支持的 PE 格式".into(),
        });
    };

    if cert_table_offset + 8 > data.len() {
        return Ok(SignatureResult {
            signed: false,
            trusted: false,
            signer: "未知".into(),
            fingerprint: "".into(),
            timestamp: "".into(),
            signature_type: "PE".into(),
            details: "无法定位证书表".into(),
        });
    }

    let cert_table_size = u32::from_le_bytes([
        data[cert_table_offset + 4], data[cert_table_offset + 5],
        data[cert_table_offset + 6], data[cert_table_offset + 7],
    ]);

    let signed = cert_table_size > 0;

    Ok(SignatureResult {
        signed,
        trusted: false, // 需要 Windows API 验证信任链，简化处理
        signer: if signed { "Windows Authenticode 签名" } else { "未签名" }.into(),
        fingerprint: "".into(),
        timestamp: "".into(),
        signature_type: "PE (Authenticode)".into(),
        details: if signed {
            "文件已进行数字签名，建议在 Windows 上验证证书信任链".into()
        } else {
            "文件未进行数字签名".into()
        },
    })
}

/// 验证 Mach-O 文件签名 (macOS)
fn verify_macho_signature(data: &[u8], _path: &Path) -> Result<SignatureResult, SafeguardError> {
    // macOS 代码签名通过 LC_CODE_SIGNATURE load command 检测
    // 简化实现，检测常见签名特征

    // 查找 codesignature load command
    let has_signature = data.windows(8).any(|w| w == &[0x1D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    Ok(SignatureResult {
        signed: has_signature,
        trusted: false,
        signer: if has_signature { "macOS 代码签名" } else { "未签名" }.into(),
        fingerprint: "".into(),
        timestamp: "".into(),
        signature_type: "Mach-O (Code Signing)".into(),
        details: if has_signature {
            "文件已进行 macOS 代码签名".into()
        } else {
            "文件未进行 macOS 代码签名".into()
        },
    })
}

/// 尝试 GPG 验证（需要系统安装 gpg）
pub fn verify_gpg(path: &Path, sig_path: &Path) -> Result<SignatureResult, SafeguardError> {
    use std::process::Command;

    let output = Command::new("gpg")
        .args(["--verify", "--status-fd", "1"])
        .arg(sig_path)
        .arg(path)
        .output();

    match output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);

            let trusted = stdout.contains("GOODSIG") || stdout.contains("VALIDSIG");
            let signer = stdout.lines()
                .find(|l| l.starts_with("GOODSIG"))
                .map(|l| {
                    let parts: Vec<&str> = l.split_whitespace().collect();
                    if parts.len() >= 3 {
                        parts[2..].join(" ")
                    } else {
                        "未知".into()
                    }
                })
                .unwrap_or_else(|| "未知".into());

            let fingerprint = stdout.lines()
                .find(|l| l.starts_with("VALIDSIG"))
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();

            Ok(SignatureResult {
                signed: out.status.success(),
                trusted,
                signer,
                fingerprint,
                timestamp: "".into(),
                signature_type: "GPG".into(),
                details: if out.status.success() {
                    stderr.lines().next().unwrap_or("GPG 验证成功").to_string()
                } else {
                    stderr.lines().next().unwrap_or("GPG 验证失败").to_string()
                },
            })
        }
        Err(_) => Err(SafeguardError::SignatureError("GPG 未安装或无法执行".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_text_file() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        writeln!(tmp, "test file").unwrap();
        let result = verify(tmp.path()).unwrap();
        assert!(!result.signed);
    }
}

#[cfg(test)]
extern crate tempfile;