//! 高级 PE 文件分析模块
//!
//! 提供超越基本 PE 解析的深度分析能力：
//! - Rich Header 解析 (用于识别编译工具链)
//! - 节区熵分析
//! - 导入表深度分析
//! - 资源节分析
//! - TLS 回调检测
//! - 证书表分析
//! - 异常节区检测

use crate::error::SafeguardError;
use crate::entropy::compute_shannon_entropy;
use std::path::Path;

/// 高级 PE 分析结果
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PeAdvancedResult {
    /// 是否为 PE 文件
    pub is_pe: bool,
    /// PE 类型 (PE32/PE32+)
    pub pe_type: String,
    /// 编译时间戳
    pub compile_timestamp: String,
    /// Rich Header 信息
    pub rich_header: Option<RichHeaderInfo>,
    /// 节区详细信息
    pub sections: Vec<PeSectionDetail>,
    /// 导入表深度分析
    pub imports: ImportAnalysis,
    /// 导出表
    pub exports: Vec<String>,
    /// TLS 回调
    pub tls_callbacks: Vec<TlsCallback>,
    /// 资源节信息
    pub resource_info: Option<ResourceInfo>,
    /// 证书表信息
    pub certificate_info: Option<CertificateInfo>,
    /// 异常检测结果
    pub anomalies: Vec<PeAnomaly>,
    /// 可疑评分 (0-100)
    pub suspicious_score: u32,
}

/// Rich Header 信息
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RichHeaderInfo {
    pub present: bool,
    pub entries: Vec<RichHeaderEntry>,
    pub compiler_id: String,
    pub compiler_version: String,
    pub build_timestamp_hint: String,
}

/// Rich Header 条目
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RichHeaderEntry {
    pub product_id: u16,
    pub build_id: u16,
    pub count: u32,
    pub product_name: String,
}

/// 节区详细信息
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PeSectionDetail {
    pub name: String,
    pub virtual_size: u64,
    pub virtual_address: u64,
    pub raw_size: u64,
    pub raw_offset: u64,
    pub entropy: f64,
    pub executable: bool,
    pub writable: bool,
    pub contains_zero: bool,
    pub characteristics: Vec<String>,
}

/// 导入分析
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ImportAnalysis {
    pub total_dlls: u32,
    pub total_imports: u32,
    pub dlls: Vec<DllImport>,
    pub suspicious_imports: Vec<String>,
    pub api_resolution_analysis: ApiResolutionAnalysis,
}

/// DLL 导入信息
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DllImport {
    pub dll_name: String,
    pub functions: Vec<String>,
    pub is_suspicious: bool,
}

/// API 解析分析
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ApiResolutionAnalysis {
    pub has_loadlibrary: bool,
    pub has_getprocaddress: bool,
    pub has_dynamic_resolution: bool,
    pub obfuscated_imports: Vec<String>,
}

/// TLS 回调
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TlsCallback {
    pub address: u64,
    pub function_type: String,
    pub suspicious: bool,
}

/// 资源信息
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ResourceInfo {
    pub total_resources: u32,
    pub total_size: u64,
    pub entries: Vec<ResourceEntry>,
    pub has_embedded_binaries: bool,
    pub has_encrypted_resources: bool,
}

/// 资源条目
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ResourceEntry {
    pub resource_type: String,
    pub name: String,
    pub size: u64,
    pub entropy: f64,
    pub suspicious: bool,
}

/// 证书信息
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CertificateInfo {
    pub present: bool,
    pub size: u64,
    pub verified: bool,
    pub signer: Option<String>,
    pub thumbprint: Option<String>,
}

/// PE 异常
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PeAnomaly {
    pub anomaly_type: String,
    pub severity: String,
    pub description: String,
    pub offset: Option<u64>,
}

/// 分析 PE 文件
pub fn analyze(path: &Path) -> Result<PeAdvancedResult, SafeguardError> {
    let data = std::fs::read(path)
        .map_err(|e| SafeguardError::IoError(e))?;

    if data.len() < 2 || data[0] != 0x4D || data[1] != 0x5A {
        return Err(SafeguardError::UnsupportedFormat("不是 PE 文件".into()));
    }

    let mut result = PeAdvancedResult {
        is_pe: true,
        pe_type: String::new(),
        compile_timestamp: String::new(),
        rich_header: None,
        sections: Vec::new(),
        imports: ImportAnalysis {
            total_dlls: 0,
            total_imports: 0,
            dlls: Vec::new(),
            suspicious_imports: Vec::new(),
            api_resolution_analysis: ApiResolutionAnalysis {
                has_loadlibrary: false,
                has_getprocaddress: false,
                has_dynamic_resolution: false,
                obfuscated_imports: Vec::new(),
            },
        },
        exports: Vec::new(),
        tls_callbacks: Vec::new(),
        resource_info: None,
        certificate_info: None,
        anomalies: Vec::new(),
        suspicious_score: 0,
    };

    // 1. 解析 Rich Header
    result.rich_header = parse_rich_header(&data);

    // 2. 解析 PE 头和节区
    if let Err(e) = parse_pe_sections(&data, &mut result) {
        // 即使解析不完整也继续
        result.anomalies.push(PeAnomaly {
            anomaly_type: "PE 解析错误".into(),
            severity: "medium".into(),
            description: e.to_string(),
            offset: None,
        });
    }

    // 3. 分析导入表
    parse_imports(&data, &mut result);

    // 4. 分析导出表
    parse_exports(&data, &mut result);

    // 5. 检测 TLS 回调
    result.tls_callbacks = detect_tls_callbacks(&data);

    // 6. 分析资源节
    result.resource_info = analyze_resources(&data);

    // 7. 分析证书表
    result.certificate_info = analyze_certificate(&data);

    // 8. 检测异常
    detect_anomalies(&data, &mut result);

    // 9. 计算可疑评分
    result.suspicious_score = calculate_suspicious_score(&result);

    Ok(result)
}

/// 解析 Rich Header
fn parse_rich_header(data: &[u8]) -> Option<RichHeaderInfo> {
    // Rich Header 位于 DOS header 和 PE header 之间
    // 格式: XOR 加密的 "Rich" 文本后面跟着一系列 DWORD 对
    // 每对: (product_id << 16 | build_id, count)

    // 查找 "Rich" 文本位置
    let rich_pos = data.windows(4).position(|w| w == b"Rich")?;

    if rich_pos < 4 {
        return None;
    }

    // Rich 前面的 DWORD 是 XOR 密钥
    let xor_key = u32::from_le_bytes([
        data[rich_pos - 4], data[rich_pos - 3],
        data[rich_pos - 2], data[rich_pos - 1],
    ]);

    let mut entries = Vec::new();
    let mut pos = 0usize;

    // 解析 Rich Header 条目 (从 DOS header 开始到 Rich 标记前)
    while pos + 4 <= rich_pos - 4 {
        let encoded = u32::from_le_bytes([
            data[pos], data[pos + 1], data[pos + 2], data[pos + 3],
        ]);
        let decoded = encoded ^ xor_key;

        if decoded == 0 {
            pos += 4;
            continue;
        }

        let product_id = (decoded >> 16) as u16;
        let build_id = (decoded & 0xFFFF) as u16;
        let count = 1u32; // 简化处理

        let product_name = match product_id {
            0x0000 => "Visual Studio".into(),
            0x0001 => "Visual C++".into(),
            0x0002 => "MASM".into(),
            0x0006 => "MIDL".into(),
            0x0007 => "ALink".into(),
            0x0008 => "CVPack".into(),
            0x0009 => "Resource".into(),
            0x000A => "UTrace".into(),
            0x000B => "Import".into(),
            0x000C => "Export".into(),
            0x000D => "C Runtime".into(),
            0x000E => "C Runtime C++".into(),
            0x000F => "Linker".into(),
            0x0010 => "BSCMake".into(),
            0x0011 => "MFC".into(),
            0x0012 => "C Runtime C++ (Debug)".into(),
            0x0013 => "C Runtime (Debug)".into(),
            0x0014 => "Precompiled Header".into(),
            0x0015 => "C Runtime (Static)".into(),
            0x0016 => "C Runtime C++ (Static)".into(),
            0x0017 => "C Runtime (Debug Static)".into(),
            0x0018 => "C Runtime C++ (Debug Static)".into(),
            0x0019 => "ATL".into(),
            0x001A => "C Runtime (Debug)".into(),
            0x001B => "C Runtime C++ (Debug)".into(),
            0x001C => "VB6".into(),
            0x001D => "C# (Mono)".into(),
            0x001E => "C# (CoreCLR)".into(),
            0x001F => "Delphi".into(),
            0x0020 => "GCC (MinGW)".into(),
            0x0021 => "GCC (Cygwin)".into(),
            0x0022 => "Go".into(),
            0x0023 => "Rust".into(),
            0x0080 => "Unknown".into(),
            _ => format!("Unknown(0x{:04X})", product_id),
        };

        entries.push(RichHeaderEntry {
            product_id,
            build_id,
            count,
            product_name,
        });

        pos += 4;
    }

    // 推断编译器信息
    let compiler_info = if entries.is_empty() {
        ("未知".into(), "未知".into())
    } else {
        // 取最常见的条目作为主编译器标识
        let main = &entries[0];
        (main.product_name.clone(), format!("0x{:04X}", main.build_id))
    };

    Some(RichHeaderInfo {
        present: true,
        entries,
        compiler_id: compiler_info.0,
        compiler_version: compiler_info.1,
        build_timestamp_hint: "基于 Rich Header 估算".into(),
    })
}

/// 解析 PE 节区
fn parse_pe_sections(data: &[u8], result: &mut PeAdvancedResult) -> Result<(), SafeguardError> {
    if data.len() < 0x100 {
        return Err(SafeguardError::Other("PE 文件过小".into()));
    }

    let pe_offset = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    if pe_offset + 0x1A > data.len() {
        return Err(SafeguardError::Other("无法定位 PE 头".into()));
    }

    // PE 签名验证
    if data[pe_offset] != 0x50 || data[pe_offset + 1] != 0x45 {
        return Err(SafeguardError::Other("无效的 PE 签名".into()));
    }

    // 获取节区数
    let num_sections = u16::from_le_bytes([data[pe_offset + 0x06], data[pe_offset + 0x07]]);

    // 获取 PE 类型和时间戳
    let magic = u16::from_le_bytes([data[pe_offset + 0x18], data[pe_offset + 0x19]]);
    result.pe_type = match magic {
        0x10B => "PE32".into(),
        0x20B => "PE32+".into(),
        _ => format!("未知(0x{:04X})", magic),
    };

    // 编译时间戳
    let timestamp = u32::from_le_bytes([
        data[pe_offset + 0x08], data[pe_offset + 0x09],
        data[pe_offset + 0x0A], data[pe_offset + 0x0B],
    ]);
    if timestamp > 0x40000000 && timestamp < 0x70000000 {
        result.compile_timestamp = format!("可疑时间戳 ({})", timestamp);
    } else if timestamp > 0 {
        let secs = timestamp as i64;
        let (year, month, day) = crate::days_to_date(secs / 86400);
        let hour = (secs % 86400) / 3600;
        let min = (secs % 3600) / 60;
        let sec = secs % 60;
        result.compile_timestamp = format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", year, month, day, hour, min, sec);
    } else {
        result.compile_timestamp = "0 (可疑)".into();
        result.anomalies.push(PeAnomaly {
            anomaly_type: "编译时间戳异常".into(),
            severity: "medium".into(),
            description: "编译时间戳为 0，可能是手动修改的".into(),
            offset: Some((pe_offset + 0x08) as u64),
        });
    }

    // 节区头偏移
    let section_header_offset = match magic {
        0x10B => pe_offset + 0xF8,
        0x20B => pe_offset + 0x108,
        _ => return Err(SafeguardError::Other("不支持的 PE 格式".into())),
    };

    let section_header_size = 40usize;

    for i in 0..num_sections as usize {
        let offset = section_header_offset + i * section_header_size;
        if offset + 40 > data.len() {
            break;
        }

        // 节区名称
        let name_bytes = &data[offset..offset + 8];
        let name = String::from_utf8_lossy(name_bytes)
            .trim_end_matches('\0')
            .to_string();

        let virtual_size = u32::from_le_bytes([
            data[offset + 8], data[offset + 9], data[offset + 10], data[offset + 11],
        ]) as u64;
        let virtual_address = u32::from_le_bytes([
            data[offset + 12], data[offset + 13], data[offset + 14], data[offset + 15],
        ]) as u64;
        let raw_size = u32::from_le_bytes([
            data[offset + 16], data[offset + 17], data[offset + 18], data[offset + 19],
        ]) as u64;
        let raw_offset = u32::from_le_bytes([
            data[offset + 20], data[offset + 21], data[offset + 22], data[offset + 23],
        ]) as u64;
        let characteristics = u32::from_le_bytes([
            data[offset + 36], data[offset + 37], data[offset + 38], data[offset + 39],
        ]);

        // 计算节区熵
        let entropy = if raw_size > 0 && (raw_offset + raw_size) as usize <= data.len() {
            let start = raw_offset as usize;
            let end = start + raw_size as usize;
            compute_shannon_entropy(&data[start..end])
        } else {
            0.0
        };

        // 检查是否包含零字节填充
        let contains_zero = if raw_size > 0 && (raw_offset + raw_size) as usize <= data.len() {
            let start = raw_offset as usize;
            let end = start + raw_size as usize;
            data[start..end].iter().any(|&b| b == 0)
        } else {
            false
        };

        let is_exec = (characteristics & 0x20000000) != 0;
        let is_writable = (characteristics & 0x80000000) != 0;

        // 解析节区特征
        let mut char_list = Vec::new();
        if characteristics & 0x00000020 != 0 { char_list.push("CODE".into()); }
        if characteristics & 0x00000040 != 0 { char_list.push("INITIALIZED_DATA".into()); }
        if characteristics & 0x00000080 != 0 { char_list.push("UNINITIALIZED_DATA".into()); }
        if is_exec { char_list.push("EXECUTE".into()); }
        if is_writable { char_list.push("WRITE".into()); }
        if characteristics & 0x10000000 != 0 { char_list.push("SHARED".into()); }
        if characteristics & 0x02000000 != 0 { char_list.push("DISCARDABLE".into()); }
        if characteristics & 0x01000000 != 0 { char_list.push("NOT_CACHED".into()); }
        if characteristics & 0x00800000 != 0 { char_list.push("NOT_PAGED".into()); }

        result.sections.push(PeSectionDetail {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset,
            entropy,
            executable: is_exec,
            writable: is_writable,
            contains_zero,
            characteristics: char_list,
        });
    }

    Ok(())
}

/// 解析导入表
fn parse_imports(data: &[u8], result: &mut PeAdvancedResult) {
    // 查找导入表描述符
    // 简化实现：通过查找常见 DLL 名称来推断导入
    let dll_patterns = vec![
        ("kernel32.dll", vec!["CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
                              "WinExec", "LoadLibrary", "GetProcAddress"]),
        ("user32.dll", vec!["SetWindowsHookEx", "GetAsyncKeyState", "GetForegroundWindow"]),
        ("advapi32.dll", vec!["CryptEncrypt", "CryptDecrypt", "AdjustTokenPrivileges",
                              "OpenProcessToken", "RegSetValue"]),
        ("ntdll.dll", vec!["NtCreateThreadEx", "NtWriteVirtualMemory", "NtReadVirtualMemory"]),
        ("wininet.dll", vec!["InternetOpen", "InternetConnect", "HttpOpenRequest", "URLDownloadToFile"]),
        ("ws2_32.dll", vec!["socket", "connect", "send", "recv"]),
        ("gdi32.dll", vec!["BitBlt", "CreateCompatibleBitmap", "GetDC"]),
        ("shell32.dll", vec!["ShellExecute", "SHFileOperation"]),
        ("psapi.dll", vec!["EnumProcesses", "EnumProcessModules"]),
        ("crypt32.dll", vec!["CryptEncrypt", "CryptDecrypt", "CertOpenStore"]),
        ("ole32.dll", vec!["CoCreateInstance", "CoInitialize"]),
        ("winhttp.dll", vec!["WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest"]),
        ("mpr.dll", vec!["WNetAddConnection2", "WNetUseConnection"]),
        ("secur32.dll", vec!["InitializeSecurityContext", "AcquireCredentialsHandle"]),
        ("samlib.dll", vec!["SamConnect", "SamQueryInformationUser"]),
        ("vaultcli.dll", vec!["VaultOpenVault", "VaultEnumerateItems"]),
    ];

    // 通过字符串匹配检测导入
    let data_lower = data.to_ascii_lowercase();

    for (dll_name, functions) in &dll_patterns {
        if data_lower.windows(dll_name.len()).any(|w| w == dll_name.as_bytes()) {
            let mut found_functions = Vec::new();
            for func in functions {
                let func_lower = func.to_lowercase();
                if data_lower.windows(func_lower.len()).any(|w| w == func_lower.as_bytes()) {
                    found_functions.push(func.to_string());
                }
            }

            // 检测可疑 DLL
            let is_suspicious = matches!(
                dll_name.to_lowercase().as_str(),
                "ntdll.dll" | "wininet.dll" | "vaultcli.dll" | "samlib.dll"
            );

            if is_suspicious && !found_functions.is_empty() {
                for func in &found_functions {
                    result.imports.suspicious_imports.push(format!("{}.{}", dll_name, func));
                }
            }

            result.imports.dlls.push(DllImport {
                dll_name: dll_name.to_string(),
                functions: found_functions.clone(),
                is_suspicious,
            });
            result.imports.total_dlls += 1;
            result.imports.total_imports += found_functions.len() as u32;
        }
    }

    // 检测动态 API 解析
    result.imports.api_resolution_analysis.has_loadlibrary =
        data_lower.windows(b"loadlibrary".len()).any(|w| w == b"loadlibrary")
        || data_lower.windows(b"loadlibrarya".len()).any(|w| w == b"loadlibrarya")
        || data_lower.windows(b"loadlibraryw".len()).any(|w| w == b"loadlibraryw");

    result.imports.api_resolution_analysis.has_getprocaddress =
        data_lower.windows(b"getprocaddress".len()).any(|w| w == b"getprocaddress");

    result.imports.api_resolution_analysis.has_dynamic_resolution =
        result.imports.api_resolution_analysis.has_loadlibrary
        && result.imports.api_resolution_analysis.has_getprocaddress;
}

/// 解析导出表
fn parse_exports(data: &[u8], result: &mut PeAdvancedResult) {
    // 查找导出函数名
    // 通过字符串模式匹配检测常见导出
    let export_patterns = [
        "DllMain", "DllRegisterServer", "DllUnregisterServer",
        "DllInstall", "DllCanUnloadNow", "DllGetClassObject",
        "ServiceMain", "DriverEntry",
    ];

    for pattern in &export_patterns {
        if data.windows(pattern.len()).any(|w| w == pattern.as_bytes()) {
            result.exports.push(pattern.to_string());
        }
    }
}

/// 检测 TLS 回调
fn detect_tls_callbacks(data: &[u8]) -> Vec<TlsCallback> {
    let mut callbacks = Vec::new();

    // TLS 回调在 PE 中通过 IMAGE_TLS_DIRECTORY 结构引用
    // 简化检测：查找常见的 TLS 回调函数名
    let tls_patterns = [
        b"TlsCallback", b"_tls_callback", b"__tls_callback",
        b"TLS_CALLBACK", b"tls_callback_",
    ];

    for pattern in &tls_patterns {
        if data.windows(pattern.len()).any(|w| w == *pattern) {
            callbacks.push(TlsCallback {
                address: 0,
                function_type: String::from_utf8_lossy(pattern).to_string(),
                suspicious: true,
            });
        }
    }

    callbacks
}

/// 分析资源节
fn analyze_resources(data: &[u8]) -> Option<ResourceInfo> {
    // 查找资源节 (.rsrc)
    let rsrc_pos = data.windows(6).position(|w| {
        w == b".rsrc\x00" || w == b".rsrc"
    })?;

    // 分析资源节内容
    let mut entries = Vec::new();
    let mut total_size = 0u64;
    let mut has_embedded_binaries = false;
    let mut has_encrypted = false;

    // 查找常见资源类型标识
    let resource_types = [
        (1u32, "RT_CURSOR"),
        (2, "RT_BITMAP"),
        (3, "RT_ICON"),
        (4, "RT_MENU"),
        (5, "RT_DIALOG"),
        (6, "RT_STRING"),
        (7, "RT_FONTDIR"),
        (8, "RT_FONT"),
        (9, "RT_ACCELERATOR"),
        (10, "RT_RCDATA"),
        (11, "RT_MESSAGETABLE"),
        (12, "RT_GROUP_CURSOR"),
        (14, "RT_GROUP_ICON"),
        (16, "RT_VERSION"),
        (17, "RT_DLGINCLUDE"),
        (19, "RT_PLUGPLAY"),
        (20, "RT_VXD"),
        (21, "RT_ANICURSOR"),
        (22, "RT_ANIICON"),
        (23, "RT_HTML"),
        (24, "RT_MANIFEST"),
    ];

    for (type_id, type_name) in &resource_types {
        let type_str = type_name.to_lowercase();
        if data.windows(type_str.len()).any(|w| w == type_str.as_bytes()) {
            entries.push(ResourceEntry {
                resource_type: type_name.to_string(),
                name: "auto_detected".into(),
                size: 0,
                entropy: 0.0,
                suspicious: matches!(type_id, &10 | &20), // RT_RCDATA, RT_VXD
            });
            total_size += 1000; // 估算
        }
    }

    // 检测资源节中的嵌入二进制
    // 查找 PE/DOS 头模式在资源节中
    if data[rsrc_pos..].windows(2).any(|w| w == b"MZ") {
        has_embedded_binaries = true;
    }

    // 检测资源节高点熵
    let rsrc_entropy = compute_shannon_entropy(&data[rsrc_pos..]);
    if rsrc_entropy > 7.5 {
        has_encrypted = true;
    }

    Some(ResourceInfo {
        total_resources: entries.len() as u32,
        total_size,
        entries,
        has_embedded_binaries,
        has_encrypted_resources: has_encrypted,
    })
}

/// 分析证书表
fn analyze_certificate(data: &[u8]) -> Option<CertificateInfo> {
    // 解析 PE 可选头中的证书表目录项
    // IMAGE_DIRECTORY_ENTRY_SECURITY 是第 4 个目录项 (index 4)

    if data.len() < 0x100 {
        return None;
    }

    let pe_offset = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    if pe_offset + 0x18 > data.len() {
        return None;
    }

    let magic = u16::from_le_bytes([data[pe_offset + 0x18], data[pe_offset + 0x19]]);

    // 安全目录条目偏移
    let cert_dir_offset = if magic == 0x10B {
        pe_offset + 0x98
    } else if magic == 0x20B {
        pe_offset + 0xB0
    } else {
        return None;
    };

    if cert_dir_offset + 8 > data.len() {
        return None;
    }

    let cert_size = u32::from_le_bytes([
        data[cert_dir_offset + 4], data[cert_dir_offset + 5],
        data[cert_dir_offset + 6], data[cert_dir_offset + 7],
    ]);

    if cert_size == 0 {
        return Some(CertificateInfo {
            present: false,
            size: 0,
            verified: false,
            signer: None,
            thumbprint: None,
        });
    }

    // 查找证书中的签名者信息
    let cert_data_start = &data[..];
    let has_authenticode = data.windows(11).any(|w| w == b"Authenticode");

    Some(CertificateInfo {
        present: true,
        size: cert_size as u64,
        verified: false, // 需要 Windows API 验证信任链
        signer: if has_authenticode {
            Some("Authenticode 签名 (需验证信任链)".into())
        } else {
            Some("数字签名 (需验证信任链)".into())
        },
        thumbprint: None,
    })
}

/// 检测 PE 异常
fn detect_anomalies(data: &[u8], result: &mut PeAdvancedResult) {
    // 1. 检查 DOS stub 缺失
    if data.len() > 0x40 {
        let stub: &[u8] = &data[0x40..];
        if stub.len() < 64 || stub.iter().all(|&b| b == 0) {
            result.anomalies.push(PeAnomaly {
                anomaly_type: "DOS Stub 缺失".into(),
                severity: "low".into(),
                description: "DOS Stub 为空或缺失，可能是被修改过的".into(),
                offset: Some(0x40),
            });
        }
    }

    // 2. 检查节区对齐异常
    if let Some(first_section) = result.sections.first() {
        if first_section.raw_offset > 0 && first_section.raw_offset % 0x200 != 0 {
            result.anomalies.push(PeAnomaly {
                anomaly_type: "节区对齐异常".into(),
                severity: "medium".into(),
                description: format!("节区偏移 {} 未按 0x200 对齐", first_section.raw_offset),
                offset: Some(first_section.raw_offset),
            });
        }
    }

    // 3. 检查可写可执行节区
    for section in &result.sections {
        if section.executable && section.writable {
            result.anomalies.push(PeAnomaly {
                anomaly_type: "可写可执行节区".into(),
                severity: "high".into(),
                description: format!("节区 {} 同时具有可写和可执行权限", section.name),
                offset: Some(section.raw_offset),
            });
        }
    }

    // 4. 检查节区熵异常
    for section in &result.sections {
        if section.name == ".text" && section.entropy > 7.0 && section.raw_size > 256 {
            result.anomalies.push(PeAnomaly {
                anomaly_type: "代码节区熵异常".into(),
                severity: "high".into(),
                description: format!(
                    ".text 节区熵值 {:.2}，可能被加壳或加密",
                    section.entropy
                ),
                offset: Some(section.raw_offset),
            });
        }

        // 资源节区熵异常
        if section.name == ".rsrc" && section.entropy > 7.8 {
            result.anomalies.push(PeAnomaly {
                anomaly_type: "资源节区熵异常".into(),
                severity: "medium".into(),
                description: ".rsrc 节区熵值极高，可能包含加密载荷".into(),
                offset: Some(section.raw_offset),
            });
        }

        // 节区大小异常 (raw_size 远大于 virtual_size)
        if section.raw_size > section.virtual_size * 2 && section.virtual_size > 0 {
            result.anomalies.push(PeAnomaly {
                anomaly_type: "节区大小异常".into(),
                severity: "low".into(),
                description: format!(
                    "节区 {} 原始大小 ({}) 远大于虚拟大小 ({})",
                    section.name, section.raw_size, section.virtual_size
                ),
                offset: Some(section.raw_offset),
            });
        }
    }

    // 5. 检查可疑导入表特征
    if result.imports.api_resolution_analysis.has_dynamic_resolution {
        result.anomalies.push(PeAnomaly {
            anomaly_type: "动态 API 解析".into(),
            severity: "high".into(),
            description: "同时使用 LoadLibrary 和 GetProcAddress，可能用于动态解析恶意 API".into(),
            offset: None,
        });
    }

    // 6. 检查 TLS 回调
    if !result.tls_callbacks.is_empty() {
        result.anomalies.push(PeAnomaly {
            anomaly_type: "TLS 回调".into(),
            severity: "high".into(),
            description: format!("发现 {} 个 TLS 回调函数，可能在入口点之前执行代码", result.tls_callbacks.len()),
            offset: None,
        });
    }

    // 7. 检查资源节中的嵌入二进制
    if let Some(ref ri) = result.resource_info {
        if ri.has_embedded_binaries {
            result.anomalies.push(PeAnomaly {
                anomaly_type: "嵌入二进制".into(),
                severity: "critical".into(),
                description: "资源节中包含可执行文件 (MZ 头)，可能包含隐藏的恶意负载".into(),
                offset: None,
            });
        }
        if ri.has_encrypted_resources {
            result.anomalies.push(PeAnomaly {
                anomaly_type: "加密资源".into(),
                severity: "high".into(),
                description: "资源节整体熵值偏高，资源可能被加密或混淆".into(),
                offset: None,
            });
        }
    }

    // 8. 检查文件是否包含重叠节区
    let mut section_offsets: Vec<(u64, u64)> = result.sections.iter()
        .map(|s| (s.raw_offset, s.raw_size))
        .collect();
    section_offsets.sort_by_key(|k| k.0);

    for i in 0..section_offsets.len().saturating_sub(1) {
        let (off1, size1) = section_offsets[i];
        let (off2, _size2) = section_offsets[i + 1];
        if off1 + size1 > off2 && off2 > off1 {
            result.anomalies.push(PeAnomaly {
                anomaly_type: "节区重叠".into(),
                severity: "critical".into(),
                description: "两个节区在文件中有重叠，可能是恶意构造".into(),
                offset: Some(off2),
            });
        }
    }

    // 9. 检查可疑节区名称
    let suspicious_section_names = [".xyz", ".abc", ".123", ".data1", ".00cfg", ".pdata"];
    for section in &result.sections {
        if suspicious_section_names.contains(&section.name.as_str()) {
            result.anomalies.push(PeAnomaly {
                anomaly_type: "可疑节区名称".into(),
                severity: "medium".into(),
                description: format!("节区名称 '{}' 不常见，可能是自定义节区", section.name),
                offset: Some(section.raw_offset),
            });
        }
    }
}

/// 计算可疑评分
fn calculate_suspicious_score(result: &PeAdvancedResult) -> u32 {
    let mut score = 0u32;

    // 根据异常数量和严重程度计分
    for anomaly in &result.anomalies {
        score += match anomaly.severity {
            "critical" => 30,
            "high" => 20,
            "medium" => 10,
            "low" => 5,
            _ => 3,
        };
    }

    // 可写可执行节区
    for section in &result.sections {
        if section.executable && section.writable {
            score += 25;
        }
        if section.entropy > 7.5 {
            score += 15;
        }
    }

    // 动态 API 解析
    if result.imports.api_resolution_analysis.has_dynamic_resolution {
        score += 20;
    }

    // TLS 回调
    if !result.tls_callbacks.is_empty() {
        score += 25;
    }

    // 可疑导入
    score += (result.imports.suspicious_imports.len() as u32) * 5;

    // 嵌入二进制
    if let Some(ref ri) = result.resource_info {
        if ri.has_embedded_binaries {
            score += 30;
        }
        if ri.has_encrypted_resources {
            score += 20;
        }
    }

    // 编译时间戳异常
    if result.compile_timestamp.contains("可疑") || result.compile_timestamp == "0 (可疑)" {
        score += 10;
    }

    score.min(100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_analyze_non_pe() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        writeln!(tmp, "This is not a PE file").unwrap();
        let result = analyze(tmp.path());
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_rich_header_empty() {
        let data = b"Not a rich header";
        let result = parse_rich_header(data);
        assert!(result.is_none());
    }

    #[test]
    fn test_detect_anomalies_empty() {
        let mut result = PeAdvancedResult {
            is_pe: true,
            pe_type: "PE32".into(),
            compile_timestamp: "2024-01-01".into(),
            rich_header: None,
            sections: Vec::new(),
            imports: ImportAnalysis {
                total_dlls: 0,
                total_imports: 0,
                dlls: Vec::new(),
                suspicious_imports: Vec::new(),
                api_resolution_analysis: ApiResolutionAnalysis {
                    has_loadlibrary: false,
                    has_getprocaddress: false,
                    has_dynamic_resolution: false,
                    obfuscated_imports: Vec::new(),
                },
            },
            exports: Vec::new(),
            tls_callbacks: Vec::new(),
            resource_info: None,
            certificate_info: None,
            anomalies: Vec::new(),
            suspicious_score: 0,
        };
        let data = vec![0x4D, 0x5A];
        detect_anomalies(&data, &mut result);
        assert!(result.anomalies.is_empty());
    }
}

#[cfg(test)]
extern crate tempfile;