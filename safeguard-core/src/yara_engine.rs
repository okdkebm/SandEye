//! YARA 规则匹配引擎模块
//!
//! 使用 YARA 规则对文件进行恶意软件模式匹配。
//! 注意：此模块需要系统安装 libyara 库才能完整使用。
//! 如果 YARA 库不可用，引擎会优雅降级。

use crate::error::SafeguardError;
use std::path::Path;

/// YARA 扫描结果
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct YaraScanResult {
    pub rules_loaded: u32,
    pub matches: Vec<YaraMatch>,
}

/// YARA 匹配结果
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct YaraMatch {
    pub rule: String,
    pub namespace: String,
    pub severity: String,
    pub description: String,
    pub tags: Vec<String>,
    pub strings: Vec<String>,
}

/// 内置 YARA 规则
const BUILTIN_RULES: &[(&str, &str, &str, &str)] = &[
    ("suspicious_crypto_miner", "crypto", "high", "疑似加密货币挖矿软件"),
    ("suspicious_packer_detection", "packer", "medium", "检测到加壳/混淆"),
    ("suspicious_network_tool", "network", "medium", "检测到网络工具特征"),
    ("suspicious_debug_privilege", "privilege", "high", "尝试获取调试权限"),
    ("suspicious_antivirus_evasion", "evasion", "high", "检测到反病毒规避技术"),
    ("suspicious_keylogger", "keylogger", "critical", "疑似键盘记录器"),
    ("suspicious_ransomware", "ransomware", "critical", "疑似勒索软件"),
    ("suspicious_shellcode", "shellcode", "critical", "检测到 Shellcode 特征"),
    ("suspicious_trojan", "trojan", "critical", "疑似木马程序"),
    ("suspicious_injection", "injection", "high", "检测到进程注入特征"),
];

/// 对文件执行 YARA 规则扫描
pub fn scan(path: &Path) -> Result<YaraScanResult, SafeguardError> {
    // 尝试加载系统 YARA 库
    #[cfg(feature = "yara")]
    {
        return scan_with_yara_lib(path);
    }

    // 如果 YARA 特性未启用，使用内置的简单模式匹配
    #[cfg(not(feature = "yara"))]
    {
        scan_with_builtin_rules(path)
    }
}

/// 使用内置规则进行简单扫描
fn scan_with_builtin_rules(path: &Path) -> Result<YaraScanResult, SafeguardError> {
    let data = std::fs::read(path)
        .map_err(|e| SafeguardError::IoError(e))?;

    let mut matches = Vec::new();

    // 内置规则：检测常见恶意软件特征字符串
    let suspicious_patterns = [
        ("crypto_miner", "critical", vec![
            "stratum", "ethash", "minerd", "cpuminer", "xmr", "cryptonight",
            "nanopool", "ethermine", "pool.mine", "monero", "xmrig",
        ]),
        ("packer_obfuscation", "medium", vec![
            "UPX0", "UPX1", "UPX!", "packed", "aspack", "themida", "vmp",
            "enigma", "obsidium", "armadillo", "telock",
        ]),
        ("network_tool", "medium", vec![
            "nmap", "masscan", "zmap", "wireshark", "ettercap", "bettercap",
            "metasploit", "msfvenom", "payload", "exploit", "reverse shell",
        ]),
        ("privilege_escalation", "high", vec![
            "SeDebugPrivilege", "SeTakeOwnershipPrivilege", "SeBackupPrivilege",
            "CreateRemoteThread", "OpenProcessToken", "AdjustTokenPrivileges",
        ]),
        ("antivirus_evasion", "high", vec![
            "antivirus", "antivm", "vbox", "vmtools", "sandboxie", "debugger",
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        ]),
        ("keylogger", "critical", vec![
            "GetAsyncKeyState", "GetKeyState", "SetWindowsHookEx", "WH_KEYBOARD",
            "keylogger", "keystroke", "keylog", "GetForegroundWindow",
        ]),
        ("ransomware", "critical", vec![
            "ransom", "encrypt", "decrypt", "READ_ME", "HOW_TO_DECRYPT",
            "wallet", "bitcoin", "CryptoWall", "Locky", "WannaCry",
            "ransomware", "FileEncrypt", "CryptoLocker",
        ]),
        ("shellcode", "critical", vec![
            "\\x31\\xc0\\x50\\x68", "\\x6a\\x0b\\x58", "\\x31\\xd2\\x52\\x68",
            "\\x90\\x90\\x90", "\\xcc\\xcc\\xcc", "\\xe9\\x00\\x00\\x00\\x00",
        ]),
        ("trojan_features", "critical", vec![
            "backdoor", "trojan", "remote access", "RAT", "njrat", "darkComet",
            "poisonIvy", "gh0st", "HawkEye", "AgentTesla", "nanocore",
        ]),
        ("process_injection", "high", vec![
            "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
            "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext",
            "ResumeThread", "RtlCreateUserThread",
        ]),
    ];

    for (rule_name, severity, patterns) in &suspicious_patterns {
        let data_lower = data.to_ascii_lowercase();
        let found: Vec<&str> = patterns.iter()
            .filter(|p| {
                let pattern_bytes = p.as_bytes();
                data_lower.windows(pattern_bytes.len())
                    .any(|window| window == pattern_bytes)
            })
            .map(|p| *p)
            .collect();

        if !found.is_empty() {
            matches.push(YaraMatch {
                rule: rule_name.to_string(),
                namespace: "builtin".into(),
                severity: severity.to_string(),
                description: BUILTIN_RULES.iter()
                    .find(|(r, _, _, _)| *r == rule_name)
                    .map(|(_, _, _, desc)| desc.to_string())
                    .unwrap_or_else(|| rule_name.to_string()),
                tags: vec![severity.to_string()],
                strings: found.iter().map(|s| format!("匹配到特征: {}", s)).collect(),
            });
        }
    }

    Ok(YaraScanResult {
        rules_loaded: suspicious_patterns.len() as u32,
        matches,
    })
}

/// 使用系统 YARA 库进行扫描（需要 cargo feature "yara"）
#[cfg(feature = "yara")]
fn scan_with_yara_lib(path: &Path) -> Result<YaraScanResult, SafeguardError> {
    // 此功能需要系统中安装 libyara 开发库
    // 在 Ubuntu: apt install libyara-dev
    // 在 macOS: brew install yara
    // 在 Windows: 需要从源码编译 libyara 或使用 vcpkg
    
    let data = std::fs::read(path)
        .map_err(|e| SafeguardError::IoError(e))?;
    let mut matches = Vec::new();

    // 使用 yara-rust 库进行扫描
    // 注意: 这需要 cargo add yara 并在 Cargo.toml 中启用
    // 以下为示意代码，实际使用时需要适配 yara-rust crate 的 API
    
    let compiler = yara::Compiler::new()
        .map_err(|e| SafeguardError::YaraError(e.to_string()))?;
    
    // 加载内置规则
    // compiler.add_rules_str(BUILTIN_YARA_RULES)?;
    
    let rules = compiler.compile_rules()
        .map_err(|e| SafeguardError::YaraError(e.to_string()))?;
    
    let scanner = rules.scanner();
    let results = scanner.scan(&data)
        .map_err(|e| SafeguardError::YaraError(e.to_string()))?;
    
    for result in results.iter() {
        let mut strings = Vec::new();
        for s in result.strings.iter() {
            strings.push(format!("offset 0x{:x}: {}", s.offset, s.data));
        }
        
        matches.push(YaraMatch {
            rule: result.identifier.to_string(),
            namespace: result.namespace.clone().unwrap_or_default(),
            severity: result.metadata.iter()
                .find(|m| m.identifier == "severity")
                .map(|m| m.value.clone())
                .unwrap_or_else(|| "medium".to_string()),
            description: result.metadata.iter()
                .find(|m| m.identifier == "description")
                .map(|m| m.value.clone())
                .unwrap_or_default(),
            tags: result.tags.clone(),
            strings,
        });
    }
    
    Ok(YaraScanResult {
        rules_loaded: rules.len() as u32,
        matches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_empty_file() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        writeln!(tmp, "Hello, world!").unwrap();
        let result = scan(tmp.path()).unwrap();
        assert!(result.matches.is_empty());
    }

    #[test]
    fn test_scan_ransomware_keywords() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        writeln!(tmp, "This is a test with ransomware encrypt bitcoin wallet").unwrap();
        let result = scan(tmp.path()).unwrap();
        let ransomware_matches: Vec<_> = result.matches.iter()
            .filter(|m| m.rule == "ransomware")
            .collect();
        assert!(!ransomware_matches.is_empty());
    }
}

#[cfg(test)]
extern crate tempfile;