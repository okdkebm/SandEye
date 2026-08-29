//! 熵分析与加壳/加密检测模块
//!
//! 计算文件内容的香农熵，检测加壳、加密、混淆等恶意软件常用技术。
//! 高熵值通常表示压缩、加密或随机数据，是恶意软件加壳的常见特征。

use crate::error::SafeguardError;
use std::path::Path;

/// 熵分析结果
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EntropyResult {
    /// 全局熵值 (0.0 ~ 8.0)
    pub global_entropy: f64,
    /// 分块熵值 (每块 256 字节)
    pub block_entropies: Vec<BlockEntropy>,
    /// 高熵块比例
    pub high_entropy_ratio: f64,
    /// 是否疑似加壳
    pub likely_packed: bool,
    /// 是否疑似加密
    pub likely_encrypted: bool,
    /// 可疑原因
    pub suspicious_reasons: Vec<String>,
    /// 检测到的可能加壳工具
    pub detected_packers: Vec<String>,
}

/// 数据块熵值
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BlockEntropy {
    pub offset: u64,
    pub size: u64,
    pub entropy: f64,
    pub suspicious: bool,
}

/// 计算文件熵值
pub fn analyze(path: &Path) -> Result<EntropyResult, SafeguardError> {
    let data = std::fs::read(path)
        .map_err(|e| SafeguardError::IoError(e))?;

    if data.is_empty() {
        return Ok(EntropyResult {
            global_entropy: 0.0,
            block_entropies: Vec::new(),
            high_entropy_ratio: 0.0,
            likely_packed: false,
            likely_encrypted: false,
            suspicious_reasons: Vec::new(),
            detected_packers: Vec::new(),
        });
    }

    // 计算全局熵
    let global_entropy = compute_shannon_entropy(&data);

    // 分块熵分析 (每块 256 字节)
    let block_size = 256usize;
    let mut block_entropies = Vec::new();
    let mut high_entropy_blocks = 0u64;
    let total_blocks = (data.len() + block_size - 1) / block_size;

    for (i, chunk) in data.chunks(block_size).enumerate() {
        let entropy = compute_shannon_entropy(chunk);
        let is_suspicious = entropy > 7.0;
        if is_suspicious {
            high_entropy_blocks += 1;
        }
        block_entropies.push(BlockEntropy {
            offset: (i * block_size) as u64,
            size: chunk.len() as u64,
            entropy,
            suspicious: is_suspicious,
        });
    }

    let high_entropy_ratio = if total_blocks > 0 {
        high_entropy_blocks as f64 / total_blocks as f64
    } else {
        0.0
    };

    let mut suspicious_reasons = Vec::new();
    let mut detected_packers = Vec::new();

    // 检测加壳特征
    let likely_packed = detect_packed(&data, &mut suspicious_reasons, &mut detected_packers);

    // 检测加密特征
    let likely_encrypted = global_entropy > 7.5 && high_entropy_ratio > 0.8;

    if likely_encrypted {
        suspicious_reasons.push(format!("全局熵值极高 ({:.2})，疑似加密文件", global_entropy));
    }

    // 检测节区熵异常 (PE 文件)
    if data.len() > 2 && data[0] == 0x4D && data[1] == 0x5A {
        detect_pe_section_entropy_anomaly(&data, &mut suspicious_reasons);
    }

    Ok(EntropyResult {
        global_entropy,
        block_entropies,
        high_entropy_ratio,
        likely_packed,
        likely_encrypted,
        suspicious_reasons,
        detected_packers,
    })
}

/// 计算香农熵
pub fn compute_shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut frequency = [0u64; 256];
    for &byte in data {
        frequency[byte as usize] += 1;
    }

    let len = data.len() as f64;
    let mut entropy = 0.0_f64;

    for &count in frequency.iter() {
        if count == 0 {
            continue;
        }
        let p = count as f64 / len;
        entropy -= p * p.log2();
    }

    // 归一化到 0-8
    (entropy * 100.0).round() / 100.0
}

/// 检测加壳特征
fn detect_packed(data: &[u8], reasons: &mut Vec<String>, packers: &mut Vec<String>) -> bool {
    let mut packed = false;

    // 检测 UPX 加壳
    if data.windows(3).any(|w| w == b"UPX") || data.windows(4).any(|w| w == b"UPX0" || w == b"UPX1") {
        packed = true;
        packers.push("UPX".into());
        reasons.push("检测到 UPX 加壳特征".into());
    }

    // 检测 ASPack
    if data.windows(6).any(|w| w == b"aspack") || data.windows(8).any(|w| w == b"!ASPack!") {
        packed = true;
        packers.push("ASPack".into());
        reasons.push("检测到 ASPack 加壳特征".into());
    }

    // 检测 Themida
    if data.windows(7).any(|w| w == b"Themida") || data.windows(6).any(|w| w == b"WinLic") {
        packed = true;
        packers.push("Themida".into());
        reasons.push("检测到 Themida 加壳特征".into());
    }

    // 检测 VMProtect
    if data.windows(8).any(|w| w == b"VMProtect") || data.windows(4).any(|w| w == b"VMP\x01") {
        packed = true;
        packers.push("VMProtect".into());
        reasons.push("检测到 VMProtect 加壳特征".into());
    }

    // 检测 Enigma
    if data.windows(6).any(|w| w == b"enigma") || data.windows(6).any(|w| w == b"Enigma") {
        packed = true;
        packers.push("Enigma Protector".into());
        reasons.push("检测到 Enigma Protector 加壳特征".into());
    }

    // 检测 Obsidium
    if data.windows(8).any(|w| w == b"Obsidium") {
        packed = true;
        packers.push("Obsidium".into());
        reasons.push("检测到 Obsidium 加壳特征".into());
    }

    // 检测 Armadillo
    if data.windows(9).any(|w| w == b"Armadillo") || data.windows(4).any(|w| w == b"null" && w == b"null") {
        packed = true;
        packers.push("Armadillo".into());
        reasons.push("检测到 Armadillo 加壳特征".into());
    }

    // 检测 tElock
    if data.windows(6).any(|w| w == b"tElock") || data.windows(7).any(|w| w == b"tELock") {
        packed = true;
        packers.push("tElock".into());
        reasons.push("检测到 tElock 加壳特征".into());
    }

    // 检测 MPRESS
    if data.windows(6).any(|w| w == b"MPRESS") || data.windows(5).any(|w| w == b"MPRE") {
        packed = true;
        packers.push("MPRESS".into());
        reasons.push("检测到 MPRESS 加壳特征".into());
    }

    // 检测基于熵值的加壳推断
    if !packed {
        // 对 PE 文件进行更深入的熵分析
        if data.len() > 2 && data[0] == 0x4D && data[1] == 0x5A {
            if let Ok(pe_entropy_analysis) = analyze_pe_entropy(data) {
                if pe_entropy_analysis.section_entropy_high {
                    packed = true;
                    reasons.push("PE 节区熵值异常，疑似加壳".into());
                }
            }
        }
    }

    packed
}

/// PE 节区熵分析结果
struct PeSectionEntropy {
    section_entropy_high: bool,
}

/// 分析 PE 节区熵
fn analyze_pe_entropy(data: &[u8]) -> Result<PeSectionEntropy, SafeguardError> {
    if data.len() < 0x100 {
        return Ok(PeSectionEntropy { section_entropy_high: false });
    }

    let pe_offset = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    if pe_offset + 0x18 > data.len() {
        return Ok(PeSectionEntropy { section_entropy_high: false });
    }

    let magic_offset = pe_offset + 0x18;
    let magic = u16::from_le_bytes([data[magic_offset], data[magic_offset + 1]]);

    let num_sections_offset = pe_offset + 0x06;
    if num_sections_offset + 2 > data.len() {
        return Ok(PeSectionEntropy { section_entropy_high: false });
    }
    let num_sections = u16::from_le_bytes([data[num_sections_offset], data[num_sections_offset + 1]]);

    // 节区头偏移
    let section_header_offset = if magic == 0x10B {
        pe_offset + 0xF8
    } else if magic == 0x20B {
        pe_offset + 0x108
    } else {
        return Ok(PeSectionEntropy { section_entropy_high: false });
    };

    let section_header_size = 40usize;
    let mut high_entropy_sections = 0u32;

    for i in 0..num_sections as usize {
        let offset = section_header_offset + i * section_header_size;
        if offset + 36 > data.len() {
            break;
        }

        // 节区原始数据偏移和大小
        let raw_offset = u32::from_le_bytes([
            data[offset + 20], data[offset + 21], data[offset + 22], data[offset + 23],
        ]) as usize;
        let raw_size = u32::from_le_bytes([
            data[offset + 16], data[offset + 17], data[offset + 18], data[offset + 19],
        ]) as usize;

        if raw_offset + raw_size > data.len() || raw_size == 0 {
            continue;
        }

        let section_data = &data[raw_offset..raw_offset + raw_size];
        let section_entropy = compute_shannon_entropy(section_data);

        // 代码节 (.text) 通常熵值在 5.0-6.5 之间
        // 如果代码节熵值 > 7.0，可能被加壳
        if section_entropy > 7.0 {
            high_entropy_sections += 1;
        }
    }

    Ok(PeSectionEntropy {
        section_entropy_high: high_entropy_sections > 0,
    })
}

/// 检测 PE 节区熵异常
fn detect_pe_section_entropy_anomaly(data: &[u8], reasons: &mut Vec<String>) {
    if data.len() < 0x100 {
        return;
    }

    let pe_offset = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    if pe_offset + 0x18 > data.len() {
        return;
    }

    let magic_offset = pe_offset + 0x18;
    let magic = u16::from_le_bytes([data[magic_offset], data[magic_offset + 1]]);

    let num_sections_offset = pe_offset + 0x06;
    if num_sections_offset + 2 > data.len() {
        return;
    }
    let num_sections = u16::from_le_bytes([data[num_sections_offset], data[num_sections_offset + 1]]);

    let section_header_offset = if magic == 0x10B {
        pe_offset + 0xF8
    } else if magic == 0x20B {
        pe_offset + 0x108
    } else {
        return;
    };

    let section_header_size = 40usize;
    let mut high_entropy_text = false;

    for i in 0..num_sections as usize {
        let offset = section_header_offset + i * section_header_size;
        if offset + 40 > data.len() {
            break;
        }

        // 节区名称
        let name = String::from_utf8_lossy(&data[offset..offset + 8]).to_string();
        let name_trimmed = name.trim_end_matches('\0');

        let raw_offset = u32::from_le_bytes([
            data[offset + 20], data[offset + 21], data[offset + 22], data[offset + 23],
        ]) as usize;
        let raw_size = u32::from_le_bytes([
            data[offset + 16], data[offset + 17], data[offset + 18], data[offset + 19],
        ]) as usize;

        if raw_offset + raw_size > data.len() || raw_size < 16 {
            continue;
        }

        let section_data = &data[raw_offset..raw_offset + raw_size];
        let section_entropy = compute_shannon_entropy(section_data);

        // 代码节熵值异常
        if name_trimmed == ".text" && section_entropy > 7.0 {
            high_entropy_text = true;
            reasons.push(format!(
                ".text 节区熵值异常 ({:.2})，可能被加壳或加密",
                section_entropy
            ));
        }

        // 资源节熵值异常
        if name_trimmed == ".rsrc" && section_entropy > 7.8 {
            reasons.push(format!(
                ".rsrc 节区熵值极高 ({:.2})，可能包含加密载荷",
                section_entropy
            ));
        }
    }

    if !high_entropy_text {
        // 检查是否所有节区都有异常高的熵值
        let mut all_high = true;
        let mut section_count = 0;
        for i in 0..num_sections as usize {
            let offset = section_header_offset + i * section_header_size;
            if offset + 40 > data.len() {
                break;
            }
            let raw_offset = u32::from_le_bytes([
                data[offset + 20], data[offset + 21], data[offset + 22], data[offset + 23],
            ]) as usize;
            let raw_size = u32::from_le_bytes([
                data[offset + 16], data[offset + 17], data[offset + 18], data[offset + 19],
            ]) as usize;
            if raw_offset + raw_size > data.len() || raw_size < 16 {
                continue;
            }
            section_count += 1;
            let section_data = &data[raw_offset..raw_offset + raw_size];
            let entropy = compute_shannon_entropy(section_data);
            if entropy < 6.5 {
                all_high = false;
            }
        }
        if section_count > 1 && all_high {
            reasons.push("所有节区熵值均异常偏高，疑似整体加壳".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entropy_of_zeros() {
        let data = vec![0u8; 1024];
        let entropy = compute_shannon_entropy(&data);
        assert!(entropy < 0.01);
    }

    #[test]
    fn test_entropy_of_random() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let seed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;
        let mut rng = seed;
        let mut data = Vec::with_capacity(1024);
        for _ in 0..1024 {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            data.push((rng >> 32) as u8);
        }
        let entropy = compute_shannon_entropy(&data);
        assert!(entropy > 7.0);
        assert!(entropy <= 8.0);
    }

    #[test]
    fn test_entropy_of_pe() {
        // PE 文件头
        let mut data = vec![0x4D, 0x5A];
        data.extend(vec![0u8; 0x3A]); // 填充到 0x3C
        let pe_offset: u32 = 0x80;
        data.extend(&pe_offset.to_le_bytes());
        data.extend(vec![0u8; 0x80 - 0x40]);
        // PE 签名
        data.extend(b"PE\x00\x00");
        data.extend(&[0x4C, 0x01]); // machine
        data.extend(&[0x02, 0x00]); // num sections
        data.extend(vec![0u8; 12]); // 填充
        data.extend(&[0x0B, 0x01]); // magic PE32
        data.extend(vec![0u8; 0xE0]); // 填充到节区头
        // 节区 1
        data.extend(b".text\x00\x00\x00");
        data.extend(&[0x00, 0x00, 0x00, 0x00]); // virtual size
        data.extend(vec![0u8; 8]); // virtual address
        data.extend(&[0x00, 0x10, 0x00, 0x00]); // raw size = 4096
        data.extend(&[0x00, 0x10, 0x00, 0x00]); // raw offset = 4096
        data.extend(vec![0u8; 12]); // 填充
        // 节区 2
        data.extend(b".data\x00\x00\x00");
        data.extend(vec![0u8; 36]);
        // 填充节区数据
        while data.len() < 0x2000 {
            data.push(0x90);
        }
        // 添加一些高熵数据到 .text
        let text_start = 0x1000usize;
        for i in text_start..text_start + 0x1000 {
            if i < data.len() {
                data[i] = ((i * 7 + 13) % 256) as u8;
            }
        }
        let result = analyze(std::path::Path::new("test.pe"));
        assert!(result.is_ok());
    }
}