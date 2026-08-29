//! 二进制文件分析模块
//!
//! 支持 PE (Windows), ELF (Linux), Mach-O (macOS) 格式的解析和安全分析。

use crate::error::SafeguardError;
use std::path::Path;

/// 二进制分析结果
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BinaryAnalysisResult {
    pub format: String,
    pub architecture: String,
    pub compile_timestamp: String,
    pub suspicious: bool,
    pub suspicious_reason: String,
    pub interesting_strings: Vec<String>,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<String>,
}

/// 节区信息
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SectionInfo {
    pub name: String,
    pub size: u64,
    pub executable: bool,
    pub writable: bool,
}

/// 分析二进制文件
pub fn analyze(path: &Path) -> Result<BinaryAnalysisResult, SafeguardError> {
    let data = std::fs::read(path)
        .map_err(|e| SafeguardError::IoError(e))?;

    // 尝试按不同格式解析
    if let Ok(result) = analyze_pe(&data) {
        return Ok(result);
    }
    if let Ok(result) = analyze_elf(&data) {
        return Ok(result);
    }
    if let Ok(result) = analyze_macho(&data) {
        return Ok(result);
    }

    // 检查是否为可执行文件
    if is_executable_header(&data) {
        return Err(SafeguardError::UnsupportedFormat("无法识别的可执行文件格式".into()));
    }

    Err(SafeguardError::UnsupportedFormat("不是二进制文件".into()))
}

/// 检查是否是已知的可执行文件头
fn is_executable_header(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    // PE: MZ
    // ELF: 0x7f ELF
    // Mach-O: 0xFEEDFACE or 0xFEEDFACF or 0xCAFEBABE
    matches!((data[0], data[1]), (0x4D, 0x5A) | (0x7F, 0x45) | (0xFE, 0xED) | (0xFE, 0xEF) | (0xCA, 0xFE))
}

/// 分析 PE 文件 (Windows)
fn analyze_pe(data: &[u8]) -> Result<BinaryAnalysisResult, SafeguardError> {
    use goblin::pe::PE;
    let pe = PE::parse(data)
        .map_err(|_| SafeguardError::UnsupportedFormat("不是有效的 PE 文件".into()))?;

    let mut sections = Vec::new();
    let mut imports = Vec::new();
    let mut interesting = Vec::new();
    let mut suspicious = false;
    let mut suspicious_reasons = Vec::new();

    // 分析节区
    if let Some(sections_ref) = pe.sections {
        for section in sections_ref {
            let name = String::from_utf8_lossy(&section.name).to_string();
            let characteristics = section.characteristics;
            let is_exec = (characteristics & 0x20000000) != 0; // IMAGE_SCN_MEM_EXECUTE
            let is_writable = (characteristics & 0x80000000) != 0; // IMAGE_SCN_MEM_WRITE

            // 检测可写可执行节区（可能是恶意行为）
            if is_exec && is_writable {
                suspicious = true;
                suspicious_reasons.push(format!("节区 {} 同时可写可执行", name));
            }

            sections.push(SectionInfo {
                name,
                size: section.virtual_size as u64,
                executable: is_exec,
                writable: is_writable,
            });
        }
    }

    // 分析导入表
    if let Some(import_data) = pe.imports {
        for import in import_data {
            if let Some(dll) = import.dll {
                let dll_name = String::from_utf8_lossy(dll).to_string();
                imports.push(dll_name);
            }
        }
    }

    // 检测可疑导入
    let suspicious_imports = ["CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
                              "WinExec", "ShellExecute", "CryptWrite"];
    for import in &imports {
        let import_lower = import.to_lowercase();
        for si in &suspicious_imports {
            if import_lower.contains(&si.to_lowercase()) {
                interesting.push(format!("可疑导入: {}", import));
            }
        }
    }

    // 提取编译时间戳 (PE 文件头中的 TimeDateStamp)
    let compile_timestamp = if let Some(header) = pe.header {
        let timestamp = header.coff_header.time_date_stamp;
        format!("{}", timestamp)
    } else {
        "未知".into()
    };

    let architecture = match pe.header.and_then(|h| h.coff_header.machine) {
        Some(0x8664) => "x86_64",
        Some(0x14C) => "x86",
        Some(0xAA64) => "ARM64",
        Some(0x1C4) => "ARM",
        _ => "未知",
    }.to_string();

    Ok(BinaryAnalysisResult {
        format: "PE (Windows 可执行文件)".into(),
        architecture,
        compile_timestamp: {
            if let Ok(ts) = compile_timestamp.parse::<u64>() {
                format_timestamp(ts)
            } else {
                "未知".into()
            }
        },
        suspicious,
        suspicious_reason: suspicious_reasons.join("; "),
        interesting_strings: interesting,
        sections,
        imports,
    })
}

/// 分析 ELF 文件 (Linux)
fn analyze_elf(data: &[u8]) -> Result<BinaryAnalysisResult, SafeguardError> {
    use goblin::elf::Elf;
    let elf = Elf::parse(data)
        .map_err(|_| SafeguardError::UnsupportedFormat("不是有效的 ELF 文件".into()))?;

    let mut sections = Vec::new();
    let mut interesting = Vec::new();
    let mut suspicious = false;
    let mut suspicious_reasons = Vec::new();

    for section in &elf.section_headers {
        let name = elf.shdr_strtab.get_at(section.sh_name)
            .unwrap_or("<unnamed>")
            .to_string();
        let is_exec = (section.sh_flags & 0x4) != 0; // SHF_EXECINSTR
        let is_writable = (section.sh_flags & 0x2) != 0; // SHF_WRITE

        if is_exec && is_writable {
            suspicious = true;
            suspicious_reasons.push(format!("节区 {} 同时可写可执行", name));
        }

        sections.push(SectionInfo {
            name,
            size: section.sh_size,
            executable: is_exec,
            writable: is_writable,
        });
    }

    // 检测可疑段
    for segment in &elf.program_headers {
        if segment.p_flags & 0x7 == 0x7 { // RWX
            suspicious = true;
            suspicious_reasons.push("发现 RWX 内存段".into());
        }
    }

    let architecture = match elf.header.e_machine {
        0x3E => "x86_64",
        0x3 => "x86",
        0x28 => "ARM",
        0xB7 => "ARM64",
        0x08 => "MIPS",
        _ => "未知",
    }.to_string();

    Ok(BinaryAnalysisResult {
        format: "ELF (Linux 可执行文件)".into(),
        architecture,
        compile_timestamp: "未知".into(),
        suspicious,
        suspicious_reason: suspicious_reasons.join("; "),
        interesting_strings: interesting,
        sections,
        imports: Vec::new(),
    })
}

/// 分析 Mach-O 文件 (macOS)
fn analyze_macho(data: &[u8]) -> Result<BinaryAnalysisResult, SafeguardError> {
    use goblin::mach::Mach;
    let mach = Mach::parse(data)
        .map_err(|_| SafeguardError::UnsupportedFormat("不是有效的 Mach-O 文件".into()))?;

    let mut sections = Vec::new();
    let mut interesting = Vec::new();
    let mut suspicious = false;
    let mut suspicious_reasons = Vec::new();

    match &mach {
        Mach::Binary(macho) => {
            for (_segment, section_list) in &macho.segments.sections() {
                for section in section_list {
                    let name = section.sectname().to_string_lossy().to_string();
                    let flags = section.flags;
                    let is_exec = (flags & 0x80000000) != 0;
                    let is_writable = (flags & 0x1) != 0;

                    if is_exec && is_writable {
                        suspicious = true;
                        suspicious_reasons.push(format!("节区 {} 同时可写可执行", name));
                    }

                    sections.push(SectionInfo {
                        name,
                        size: section.size,
                        executable: is_exec,
                        writable: is_writable,
                    });
                }
            }
        }
        _ => {
            // 通用 Mach-O 处理
        }
    }

    Ok(BinaryAnalysisResult {
        format: "Mach-O (macOS 可执行文件)".into(),
        architecture: "未知".into(),
        compile_timestamp: "未知".into(),
        suspicious,
        suspicious_reason: suspicious_reasons.join("; "),
        interesting_strings: interesting,
        sections,
        imports: Vec::new(),
    })
}

/// 将 Unix 时间戳格式化为可读字符串
fn format_timestamp(timestamp: u64) -> String {
    let secs = timestamp as i64;
    let (year, month, day) = crate::days_to_date(secs / 86400);
    let hour = (secs % 86400) / 3600;
    let min = (secs % 3600) / 60;
    let sec = secs % 60;
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", year, month, day, hour, min, sec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_analyze_text_file() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        writeln!(tmp, "This is a text file, not a binary").unwrap();
        let result = analyze(tmp.path());
        assert!(result.is_err());
    }

    #[test]
    fn test_executable_header_detection() {
        // PE header
        assert!(is_executable_header(&[0x4D, 0x5A, 0x90, 0x00]));
        // ELF header
        assert!(is_executable_header(&[0x7F, 0x45, 0x4C, 0x46]));
        // Mach-O header
        assert!(is_executable_header(&[0xFE, 0xED, 0xFA, 0xCE]));
        // Not executable
        assert!(!is_executable_header(&[0x00, 0x01, 0x02, 0x03]));
    }
}

#[cfg(test)]
extern crate tempfile;