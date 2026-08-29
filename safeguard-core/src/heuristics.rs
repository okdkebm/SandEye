//! 启发式行为检测引擎
//!
//! 基于文件的静态特征进行行为推断，检测潜在的恶意行为模式。
//! 涵盖：持久化机制、防御规避、网络通信、信息窃取、破坏行为等。

use crate::error::SafeguardError;
use std::path::Path;

/// 启发式检测结果
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HeuristicResult {
    /// 检测到的可疑行为列表
    pub suspicious_behaviors: Vec<SuspiciousBehavior>,
    /// 行为风险评分 (0-100)
    pub risk_score: u32,
    /// 行为分类
    pub categories: Vec<BehaviorCategory>,
    /// 总体评估
    pub assessment: String,
}

/// 可疑行为
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SuspiciousBehavior {
    pub name: String,
    pub category: BehaviorCategory,
    pub severity: BehaviorSeverity,
    pub description: String,
    pub evidence: Vec<String>,
    pub confidence: f64, // 0.0 - 1.0
}

/// 行为分类
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub enum BehaviorCategory {
    #[serde(rename = "persistence")]
    Persistence,           // 持久化
    #[serde(rename = "defense_evasion")]
    DefenseEvasion,        // 防御规避
    #[serde(rename = "network_communication")]
    NetworkCommunication,  // 网络通信
    #[serde(rename = "information_stealing")]
    InformationStealing,   // 信息窃取
    #[serde(rename = "destruction")]
    Destruction,           // 破坏行为
    #[serde(rename = "privilege_escalation")]
    PrivilegeEscalation,   // 权限提升
    #[serde(rename = "execution")]
    Execution,             // 执行
    #[serde(rename = "collection")]
    Collection,            // 收集
    #[serde(rename = "credential_access")]
    CredentialAccess,      // 凭据访问
    #[serde(rename = "lateral_movement")]
    LateralMovement,       // 横向移动
    #[serde(rename = "other")]
    Other,
}

/// 行为严重程度
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, PartialOrd)]
pub enum BehaviorSeverity {
    #[serde(rename = "low")]
    Low,
    #[serde(rename = "medium")]
    Medium,
    #[serde(rename = "high")]
    High,
    #[serde(rename = "critical")]
    Critical,
}

impl std::fmt::Display for BehaviorCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BehaviorCategory::Persistence => write!(f, "持久化"),
            BehaviorCategory::DefenseEvasion => write!(f, "防御规避"),
            BehaviorCategory::NetworkCommunication => write!(f, "网络通信"),
            BehaviorCategory::InformationStealing => write!(f, "信息窃取"),
            BehaviorCategory::Destruction => write!(f, "破坏行为"),
            BehaviorCategory::PrivilegeEscalation => write!(f, "权限提升"),
            BehaviorCategory::Execution => write!(f, "执行"),
            BehaviorCategory::Collection => write!(f, "收集"),
            BehaviorCategory::CredentialAccess => write!(f, "凭据访问"),
            BehaviorCategory::LateralMovement => write!(f, "横向移动"),
            BehaviorCategory::Other => write!(f, "其他"),
        }
    }
}

/// 对文件执行启发式分析
pub fn analyze(path: &Path) -> Result<HeuristicResult, SafeguardError> {
    let data = std::fs::read(path)
        .map_err(|e| SafeguardError::IoError(e))?;

    let mut behaviors = Vec::new();
    let mut categories = Vec::new();

    // 1. 分析字符串特征
    let strings = extract_strings(&data);

    // 2. 检测各种可疑行为
    detect_persistence(&strings, &data, &mut behaviors, &mut categories);
    detect_defense_evasion(&strings, &data, &mut behaviors, &mut categories);
    detect_network_communication(&strings, &data, &mut behaviors, &mut categories);
    detect_information_stealing(&strings, &data, &mut behaviors, &mut categories);
    detect_destruction(&strings, &data, &mut behaviors, &mut categories);
    detect_privilege_escalation(&strings, &data, &mut behaviors, &mut categories);
    detect_execution(&strings, &data, &mut behaviors, &mut categories);
    detect_collection(&strings, &data, &mut behaviors, &mut categories);
    detect_credential_access(&strings, &data, &mut behaviors, &mut categories);
    detect_lateral_movement(&strings, &data, &mut behaviors, &mut categories);

    // 3. 计算风险评分
    let risk_score = calculate_risk_score(&behaviors);

    // 4. 生成评估
    let assessment = generate_assessment(risk_score, &behaviors);

    // 5. 去重分类
    categories.sort_by(|a, b| a.to_string().cmp(&b.to_string()));
    categories.dedup();

    Ok(HeuristicResult {
        suspicious_behaviors: behaviors,
        risk_score,
        categories,
        assessment,
    })
}

/// 从二进制数据中提取可打印字符串
fn extract_strings(data: &[u8]) -> Vec<String> {
    let mut strings = Vec::new();
    let mut current = Vec::new();

    for &byte in data {
        if byte.is_ascii_graphic() || byte == b' ' || byte == b'\t' {
            current.push(byte);
        } else {
            if current.len() >= 4 {
                if let Ok(s) = String::from_utf8(current.clone()) {
                    strings.push(s);
                }
            }
            current.clear();
        }
    }

    if current.len() >= 4 {
        if let Ok(s) = String::from_utf8(current) {
            strings.push(s);
        }
    }

    strings
}

/// 检测持久化行为
fn detect_persistence(
    strings: &[String],
    data: &[u8],
    behaviors: &mut Vec<SuspiciousBehavior>,
    categories: &mut Vec<BehaviorCategory>,
) {
    let mut evidence = Vec::new();

    // 注册表 Run 键
    let run_key_patterns = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"CurrentVersion\Run",
        r"RunServices",
    ];
    for pattern in &run_key_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("注册表 Run 键: {}", pattern));
        }
    }

    // 计划任务
    let task_patterns = [
        "schtasks", "schtasks.exe", "at.exe", "CreateScheduledTask",
        "TaskScheduler", "ITaskScheduler", "RegisterTask",
    ];
    for pattern in &task_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("计划任务: {}", pattern));
        }
    }

    // 服务安装
    let service_patterns = [
        "CreateService", "OpenSCManager", "StartService", "sc.exe",
        "ServiceMain", "RegisterService", "InstallService",
    ];
    for pattern in &service_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("服务安装: {}", pattern));
        }
    }

    // 启动文件夹
    let startup_patterns = [
        "Startup", "Start Menu\\Programs\\Startup",
        "All Users\\Start Menu\\Programs\\Startup",
        "AppData\\Roaming\\Microsoft\\Windows\\Start Menu",
    ];
    for pattern in &startup_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("启动文件夹: {}", pattern));
        }
    }

    // Bootkit 检测
    if data.windows(8).any(|w| w == b"\\\\.\\PHYSICALDRIVE") || strings.iter().any(|s| s.contains("\\\\.\\PhysicalDrive")) {
        evidence.push("物理磁盘访问 (疑似 Bootkit)".into());
    }

    // 驱动加载
    if strings.iter().any(|s| s.contains("CreateDriver") || s.contains("ZwLoadDriver") || s.contains("DriverEntry")) {
        evidence.push("驱动加载".into());
    }

    if !evidence.is_empty() {
        categories.push(BehaviorCategory::Persistence);
        behaviors.push(SuspiciousBehavior {
            name: "持久化机制".into(),
            category: BehaviorCategory::Persistence,
            severity: if evidence.len() > 2 { BehaviorSeverity::High } else { BehaviorSeverity::Medium },
            description: "文件包含持久化机制，可能在系统启动时自动运行".into(),
            evidence,
            confidence: 0.7,
        });
    }
}

/// 检测防御规避行为
fn detect_defense_evasion(
    strings: &[String],
    data: &[u8],
    behaviors: &mut Vec<SuspiciousBehavior>,
    categories: &mut Vec<BehaviorCategory>,
) {
    let mut evidence = Vec::new();

    // 反调试
    let anti_debug_patterns = [
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "NtSetInformationThread", "HideThread", "OutputDebugString",
        "ZwQueryInformationProcess", "DebugPort", "ProcessDebugPort",
        "ProcessDebugFlags", "ProcessDebugObjectHandle",
    ];
    for pattern in &anti_debug_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("反调试: {}", pattern));
        }
    }

    // 反虚拟机
    let anti_vm_patterns = [
        "vbox", "VBoxGuest", "VBoxMouse", "VBoxService", "VBoxTray",
        "vmtools", "VMware", "vmware", "VMX", "VMMouse", "VMDrag",
        "xen", "Xen", "qemu", "QEMU", "kvm", "KVM",
        "sandbox", "Sandboxie", "SbieDll", "SbieCtrl",
        "VirtualBox", "VirtualPC", "VPCAdditions",
    ];
    for pattern in &anti_vm_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("反虚拟机: {}", pattern));
        }
    }

    // 文件隐藏
    let hide_patterns = [
        "FILE_ATTRIBUTE_HIDDEN", "SetFileAttributes", "HideFile",
        "FILE_FLAG_DELETE_ON_CLOSE", "ADMIN$",
        "attrib +h", "attrib +s",
    ];
    for pattern in &hide_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("文件隐藏: {}", pattern));
        }
    }

    // 进程注入
    let inject_patterns = [
        "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx",
        "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext",
        "ResumeThread", "RtlCreateUserThread", "NtWriteVirtualMemory",
        "ZwWriteVirtualMemory", "NtAllocateVirtualMemory",
        "ZwAllocateVirtualMemory", "NtCreateThread",
    ];
    for pattern in &inject_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("进程注入: {}", pattern));
        }
    }

    // 代码混淆/动态加载
    if strings.iter().any(|s| s.contains("GetProcAddress") && s.contains("LoadLibrary")) {
        evidence.push("动态 API 解析 (可能用于混淆)".into());
    }

    // 检测 RC4/XOR/Base64 解码循环
    let crypto_loops = [
        "xor", "rol", "rc4", "base64_decode", "aes_decrypt",
        "XOR", "ROL", "RC4", "Base64Decode",
    ];
    for pattern in &crypto_loops {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("加密/解码循环: {}", pattern));
        }
    }

    // 检测 NTAPI 直接调用 (绕过用户态钩子)
    let ntapi_patterns = [
        "NtOpenProcess", "NtReadVirtualMemory", "NtWriteVirtualMemory",
        "ZwOpenProcess", "ZwReadVirtualMemory", "ZwWriteVirtualMemory",
        "NtCreateFile", "NtDeviceIoControlFile",
    ];
    for pattern in &ntapi_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("NTAPI 直接调用: {}", pattern));
        }
    }

    if !evidence.is_empty() {
        categories.push(BehaviorCategory::DefenseEvasion);
        let has_critical = evidence.iter().any(|e| e.contains("进程注入") || e.contains("NTAPI"));
        behaviors.push(SuspiciousBehavior {
            name: "防御规避".into(),
            category: BehaviorCategory::DefenseEvasion,
            severity: if has_critical { BehaviorSeverity::Critical } else { BehaviorSeverity::High },
            description: "文件使用多种防御规避技术，可能是恶意软件的典型特征".into(),
            evidence,
            confidence: 0.8,
        });
    }
}

/// 检测网络通信行为
fn detect_network_communication(
    strings: &[String],
    _data: &[u8],
    behaviors: &mut Vec<SuspiciousBehavior>,
    categories: &mut Vec<BehaviorCategory>,
) {
    let mut evidence = Vec::new();

    // HTTP/S 通信
    let http_patterns = [
        "http://", "https://", "HTTP/1.", "POST ", "GET ", "User-Agent:",
        "WinHttp", "WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest",
        "InternetOpen", "InternetConnect", "HttpOpenRequest",
        "URLDownloadToFile", "URLOpenBlockingStream",
    ];
    for pattern in &http_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("HTTP 通信: {}", pattern));
        }
    }

    // DNS 查询
    let dns_patterns = [
        "gethostbyname", "getaddrinfo", "DnsQuery", "DnsQuery_A",
        "WSALookupServiceBegin", "NRPT",
    ];
    for pattern in &dns_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("DNS 查询: {}", pattern));
        }
    }

    // Socket 通信
    let socket_patterns = [
        "socket", "connect", "bind", "listen", "accept", "send", "recv",
        "WSASocket", "WSAStartup", "WSACleanup", "WSAConnect",
        "WSASend", "WSARecv", "ioctlsocket",
    ];
    for pattern in &socket_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("Socket 通信: {}", pattern));
        }
    }

    // 加密通信 (HTTPS)
    let tls_patterns = [
        "SSL_CTX", "SSL_new", "SSL_connect", "SSL_write", "SSL_read",
        "TLS", "OpenSSL", "Schannel", "Secur32",
        "InitializeSecurityContext", "AcquireCredentialsHandle",
        "CryptProtect", "CryptUnprotect",
    ];
    for pattern in &tls_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("加密通信: {}", pattern));
        }
    }

    // 提取可疑 IP 地址和域名
    let domains: Vec<&str> = strings.iter()
        .filter(|s| {
            s.contains(".com") || s.contains(".org") || s.contains(".net") ||
            s.contains(".ru") || s.contains(".cn") || s.contains(".xyz") ||
            s.contains(".top") || s.contains(".pw")
        })
        .filter(|s| s.len() > 5 && s.len() < 60)
        .take(5)
        .map(|s| s.as_str())
        .collect();

    for domain in &domains {
        evidence.push(format!("可疑域名: {}", domain));
    }

    // 提取 IP 地址
    let ip_patterns: Vec<&str> = strings.iter()
        .filter(|s| {
            let parts: Vec<&str> = s.split('.').collect();
            parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
        })
        .take(5)
        .map(|s| s.as_str())
        .collect();

    for ip in &ip_patterns {
        // 排除常见内网地址
        if !ip.starts_with("10.") && !ip.starts_with("192.168.") &&
           !ip.starts_with("127.") && !ip.starts_with("0.") &&
           !ip.starts_with("255.") {
            evidence.push(format!("可疑 IP 地址: {}", ip));
        }
    }

    if !evidence.is_empty() {
        categories.push(BehaviorCategory::NetworkCommunication);
        let has_c2 = evidence.iter().any(|e| e.contains("可疑域名") || e.contains("可疑 IP"));
        behaviors.push(SuspiciousBehavior {
            name: "网络通信".into(),
            category: BehaviorCategory::NetworkCommunication,
            severity: if has_c2 { BehaviorSeverity::Critical } else { BehaviorSeverity::Medium },
            description: "文件包含网络通信功能，可能连接远程服务器".into(),
            evidence,
            confidence: 0.75,
        });
    }
}

/// 检测信息窃取行为
fn detect_information_stealing(
    strings: &[String],
    _data: &[u8],
    behaviors: &mut Vec<SuspiciousBehavior>,
    categories: &mut Vec<BehaviorCategory>,
) {
    let mut evidence = Vec::new();

    // 浏览器数据窃取
    let browser_patterns = [
        "Chrome", "Firefox", "Opera", "Brave", "Edge", "Vivaldi",
        "cookies", "Cookies", "Login Data", "Web Data",
        "Local State", "Bookmarks", "History",
        "Default\\Cookies", "\\AppData\\Local\\Google\\Chrome\\",
        "\\AppData\\Roaming\\Mozilla\\Firefox\\",
        "\\AppData\\Local\\Microsoft\\Edge\\",
    ];
    for pattern in &browser_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("浏览器数据窃取: {}", pattern));
        }
    }

    // 密码凭据窃取
    let credential_patterns = [
        "password", "Password", "PASSWORD", "passwd", "Passwd",
        "username", "Username", "USERNAME", "login", "Login",
        "credential", "Credential", "vault", "Vault",
        "token", "Token", "session", "Session",
        "SamDecrypt", "lsadump", "wdigest",
        "MSV1_0", "kerberos", "NTLM",
    ];
    for pattern in &credential_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("凭据窃取: {}", pattern));
        }
    }

    // 键盘记录
    let keylog_patterns = [
        "GetAsyncKeyState", "GetKeyState", "GetKeyboardState",
        "SetWindowsHookEx", "WH_KEYBOARD", "WH_KEYBOARD_LL",
        "keylogger", "KeyLogger", "KEYLOGGER",
        "GetForegroundWindow", "GetWindowText",
        "keyboard", "Keyboard", "_KEYBOARD_",
    ];
    for pattern in &keylog_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("键盘记录: {}", pattern));
        }
    }

    // 屏幕截取
    let screen_patterns = [
        "GetDC", "CreateCompatibleDC", "CreateCompatibleBitmap",
        "BitBlt", "ScreenCapture", "captureScreen",
        "GetDesktopWindow", "GetWindowDC",
        "PrintWindow", "GDI32", "gdi32",
    ];
    for pattern in &screen_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("屏幕截取: {}", pattern));
        }
    }

    // 剪贴板监控
    let clipboard_patterns = [
        "OpenClipboard", "GetClipboardData", "SetClipboardData",
        "CloseClipboard", "EnumClipboardFormats",
        "CF_TEXT", "CF_UNICODETEXT",
    ];
    for pattern in &clipboard_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("剪贴板监控: {}", pattern));
        }
    }

    if !evidence.is_empty() {
        categories.push(BehaviorCategory::InformationStealing);
        let has_critical = evidence.iter().any(|e| e.contains("浏览器数据") || e.contains("键盘记录"));
        behaviors.push(SuspiciousBehavior {
            name: "信息窃取".into(),
            category: BehaviorCategory::InformationStealing,
            severity: if has_critical { BehaviorSeverity::Critical } else { BehaviorSeverity::High },
            description: "文件包含信息窃取功能，可能窃取浏览器数据、密码或键盘输入".into(),
            evidence,
            confidence: 0.8,
        });
    }
}

/// 检测破坏行为
fn detect_destruction(
    strings: &[String],
    _data: &[u8],
    behaviors: &mut Vec<SuspiciousBehavior>,
    categories: &mut Vec<BehaviorCategory>,
) {
    let mut evidence = Vec::new();

    // 文件加密 (勒索软件)
    let encrypt_patterns = [
        "EncryptFile", "DecryptFile", "FileEncrypt", "FileDecrypt",
        "AESEncrypt", "AESDecrypt", "RSAEncrypt", "RSADecrypt",
        "CryptEncrypt", "CryptDecrypt", "CryptExportKey",
        "ransomware", "Ransomware", "ransom",
        "encrypt", "Encrypt", "decrypt", "Decrypt",
        "READ_ME", "HELP_DECRYPT", "HOW_TO_DECRYPT",
        "wallet", "bitcoin", "Bitcoin", "BTC",
        ".encrypted", ".locked", ".crypted",
    ];
    for pattern in &encrypt_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("文件加密/勒索: {}", pattern));
        }
    }

    // 文件删除/破坏
    let delete_patterns = [
        "DeleteFile", "RemoveDirectory", "SHFileOperation",
        "NtDeleteFile", "ZwDeleteFile",
        "FormatMessage", "format", "Format",
        "CHKDSK", "chkdsk", "bootsect",
        "mbr", "MBR", "\\\\.\\PhysicalDrive", "\\\\.\\C:",
        "VolumeShadowCopy", "vssadmin", "bcdedit",
    ];
    for pattern in &delete_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("文件/系统破坏: {}", pattern));
        }
    }

    // 自毁/清理
    let cleanup_patterns = [
        "selfdestruct", "self_delete", "SelfDelete",
        "DeleteSelf", "cleanup", "Cleanup",
        "RemoveSelf", "UninstallSelf",
        "MoveFileEx", "MOVEFILE_DELAY_UNTIL_REBOOT",
    ];
    for pattern in &cleanup_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("自毁/清理: {}", pattern));
        }
    }

    if !evidence.is_empty() {
        categories.push(BehaviorCategory::Destruction);
        let has_critical = evidence.iter().any(|e| e.contains("勒索") || e.contains("MBR") || e.contains("PhysicalDrive"));
        behaviors.push(SuspiciousBehavior {
            name: "破坏行为".into(),
            category: BehaviorCategory::Destruction,
            severity: if has_critical { BehaviorSeverity::Critical } else { BehaviorSeverity::High },
            description: "文件包含破坏性行为，可能加密、删除文件或破坏系统".into(),
            evidence,
            confidence: 0.85,
        });
    }
}

/// 检测权限提升
fn detect_privilege_escalation(
    strings: &[String],
    _data: &[u8],
    behaviors: &mut Vec<SuspiciousBehavior>,
    categories: &mut Vec<BehaviorCategory>,
) {
    let mut evidence = Vec::new();

    let priv_patterns = [
        "SeDebugPrivilege", "SeTakeOwnershipPrivilege", "SeBackupPrivilege",
        "SeRestorePrivilege", "SeLoadDriverPrivilege", "SeShutdownPrivilege",
        "SeIncreaseQuotaPrivilege", "SeTcbPrivilege", "SeSecurityPrivilege",
        "AdjustTokenPrivileges", "OpenProcessToken", "OpenThreadToken",
        "LookupPrivilegeValue", "EnablePrivilege",
        "ZwAdjustPrivilegesToken", "NtAdjustPrivilegesToken",
        "UAC", "uac", "bypassUAC", "BypassUAC",
        "token", "Token", "impersonate", "Impersonate",
        "SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege",
        "whoami", "runas", "runasadmin",
    ];
    for pattern in &priv_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("权限提升: {}", pattern));
        }
    }

    // UAC 绕过
    let uac_patterns = [
        "fodhelper", "computerdefaults", "sdclt", "eventvwr",
        "slui", "appinfo", "consent",
        "HKCU\\Software\\Classes\\ms-settings",
        "ShellExecute", "runas",
    ];
    for pattern in &uac_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("UAC 绕过: {}", pattern));
        }
    }

    if !evidence.is_empty() {
        categories.push(BehaviorCategory::PrivilegeEscalation);
        behaviors.push(SuspiciousBehavior {
            name: "权限提升".into(),
            category: BehaviorCategory::PrivilegeEscalation,
            severity: BehaviorSeverity::High,
            description: "文件尝试获取更高权限或绕过 UAC".into(),
            evidence,
            confidence: 0.75,
        });
    }
}

/// 检测执行/下载行为
fn detect_execution(
    strings: &[String],
    _data: &[u8],
    behaviors: &mut Vec<SuspiciousBehavior>,
    categories: &mut Vec<BehaviorCategory>,
) {
    let mut evidence = Vec::new();

    // 远程文件下载
    let download_patterns = [
        "URLDownloadToFile", "URLDownloadToFileW", "URLOpenBlockingStream",
        "WinHttpRequest", "XMLHttpRequest", "MSXML2",
        "DownloadFile", "WebClient", "WebDownload",
        "curl", "wget", "Invoke-WebRequest",
        "BITSAdmin", "bitsadmin", "Start-BitsTransfer",
    ];
    for pattern in &download_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("远程下载: {}", pattern));
        }
    }

    // Shell 执行
    let shell_patterns = [
        "WinExec", "ShellExecute", "ShellExecuteEx",
        "CreateProcess", "CreateProcessAsUser", "CreateProcessWithLogon",
        "system", "popen", "exec", "fork",
        "cmd.exe", "cmd", "powershell", "PowerShell",
        "/bin/bash", "/bin/sh", "/bin/zsh",
        "wscript", "cscript",
    ];
    for pattern in &shell_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("命令执行: {}", pattern));
        }
    }

    // DLL 劫持/旁加载
    let dll_patterns = [
        "LoadLibrary", "LoadLibraryEx", "GetProcAddress",
        "DllMain", "DllRegisterServer", "DllInstall",
        "LdrLoadDll", "LdrGetProcedureAddress",
        "DLL Hijacking", "DLL Proxying",
    ];
    for pattern in &dll_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("DLL 加载: {}", pattern));
        }
    }

    if !evidence.is_empty() {
        categories.push(BehaviorCategory::Execution);
        behaviors.push(SuspiciousBehavior {
            name: "执行/下载".into(),
            category: BehaviorCategory::Execution,
            severity: if evidence.iter().any(|e| e.contains("远程下载")) {
                BehaviorSeverity::High
            } else {
                BehaviorSeverity::Medium
            },
            description: "文件包含执行外部程序或下载远程文件的功能".into(),
            evidence,
            confidence: 0.7,
        });
    }
}

/// 检测信息收集行为
fn detect_collection(
    strings: &[String],
    _data: &[u8],
    behaviors: &mut Vec<SuspiciousBehavior>,
    categories: &mut Vec<BehaviorCategory>,
) {
    let mut evidence = Vec::new();

    // 系统信息收集
    let sysinfo_patterns = [
        "GetComputerName", "GetUserName", "GetWindowsDirectory",
        "GetSystemDirectory", "GetSystemInfo", "GetNativeSystemInfo",
        "GetVersionEx", "GetProductInfo", "GetKeyboardLayoutList",
        "GetAdaptersInfo", "GetIpAddrTable", "GetNetworkParams",
        "WMI", "winmgmts", "IWbemServices",
        "Select * from Win32_", "SELECT * FROM Win32_",
        "Processor", "BIOS", "BaseBoard",
        "MAC", "MACAddress", "hostname", "HostName",
        "whoami", "systeminfo", "ipconfig", "netstat",
    ];
    for pattern in &sysinfo_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("系统信息收集: {}", pattern));
        }
    }

    // 文件列表/枚举
    let file_enum_patterns = [
        "FindFirstFile", "FindNextFile", "FindClose",
        "FindFirstFileEx", "NtQueryDirectoryFile",
        "GetCurrentDirectory", "SetCurrentDirectory",
        "GetLogicalDrives", "GetDriveType",
        "Directory", "directory", "GetFiles",
        "*.doc", "*.pdf", "*.xls", "*.txt",
    ];
    for pattern in &file_enum_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("文件枚举: {}", pattern));
        }
    }

    // 进程枚举
    let proc_enum_patterns = [
        "CreateToolhelp32Snapshot", "Process32First", "Process32Next",
        "EnumProcesses", "EnumProcessModules",
        "NtQuerySystemInformation", "ZwQuerySystemInformation",
        "GetModuleFileNameEx", "GetProcessImageFileName",
        "tasklist", "ps", "top",
    ];
    for pattern in &proc_enum_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("进程枚举: {}", pattern));
        }
    }

    if !evidence.is_empty() {
        categories.push(BehaviorCategory::Collection);
        behaviors.push(SuspiciousBehavior {
            name: "信息收集".into(),
            category: BehaviorCategory::Collection,
            severity: if evidence.len() > 3 { BehaviorSeverity::High } else { BehaviorSeverity::Medium },
            description: "文件收集系统、文件和进程信息，可能是侦察行为".into(),
            evidence,
            confidence: 0.7,
        });
    }
}

/// 检测凭据访问
fn detect_credential_access(
    strings: &[String],
    _data: &[u8],
    behaviors: &mut Vec<SuspiciousBehavior>,
    categories: &mut Vec<BehaviorCategory>,
) {
    let mut evidence = Vec::new();

    // SAM/LSA 访问
    let sam_patterns = [
        "\\\\.\\SAM", "\\\\.\\SYSTEM", "\\\\.\\SECURITY",
        "SAM\\SAM", "SECURITY\\Policy",
        "lsass", "LSASS", "lsaas", "lsaexe",
        "Lsass", "Lsaisa", "Mimikatz", "mimikatz",
        "sekurlsa", "logonpasswords",
    ];
    for pattern in &sam_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("SAM/LSA 访问: {}", pattern));
        }
    }

    // 内存凭据读取
    let memory_patterns = [
        "OpenProcess", "PROCESS_VM_READ", "PROCESS_QUERY_INFORMATION",
        "ReadProcessMemory", "MiniDumpWriteDump",
        "NtReadVirtualMemory", "ZwReadVirtualMemory",
        "DbgHelp", "MiniDump",
    ];
    for pattern in &memory_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("内存凭据读取: {}", pattern));
        }
    }

    if !evidence.is_empty() {
        categories.push(BehaviorCategory::CredentialAccess);
        behaviors.push(SuspiciousBehavior {
            name: "凭据访问".into(),
            category: BehaviorCategory::CredentialAccess,
            severity: BehaviorSeverity::Critical,
            description: "文件尝试访问系统凭据或密码哈希".into(),
            evidence,
            confidence: 0.9,
        });
    }
}

/// 检测横向移动
fn detect_lateral_movement(
    strings: &[String],
    _data: &[u8],
    behaviors: &mut Vec<SuspiciousBehavior>,
    categories: &mut Vec<BehaviorCategory>,
) {
    let mut evidence = Vec::new();

    // SMB/WMI 远程执行
    let lateral_patterns = [
        "WNetAddConnection2", "WNetUseConnection",
        "NetShareEnum", "NetShareAdd", "NetUseAdd",
        "NetRemoteTOD", "NetServerEnum",
        "WinRM", "winrm", "WSMan",
        "wmic", "WMIC", "Invoke-WmiMethod",
        "Invoke-Command", "Enter-PSSession",
        "psexec", "PsExec", "PAExec",
        "smb", "SMB", "\\\\",
        "Admin$", "C$", "IPC$",
    ];
    for pattern in &lateral_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("横向移动: {}", pattern));
        }
    }

    // RDP
    let rdp_patterns = [
        "RDP", "rdp", "TermService", "Terminal Services",
        "Mstsc", "mstsc", "Remote Desktop",
        "FreeRDP", "xfreerdp",
    ];
    for pattern in &rdp_patterns {
        if strings.iter().any(|s| s.contains(pattern)) {
            evidence.push(format!("RDP: {}", pattern));
        }
    }

    if !evidence.is_empty() {
        categories.push(BehaviorCategory::LateralMovement);
        behaviors.push(SuspiciousBehavior {
            name: "横向移动".into(),
            category: BehaviorCategory::LateralMovement,
            severity: BehaviorSeverity::Critical,
            description: "文件包含横向移动功能，可能尝试在网络中传播".into(),
            evidence,
            confidence: 0.85,
        });
    }
}

/// 计算风险评分
fn calculate_risk_score(behaviors: &[SuspiciousBehavior]) -> u32 {
    let mut score = 0u32;

    for behavior in behaviors {
        score += match behavior.severity {
            BehaviorSeverity::Low => 5,
            BehaviorSeverity::Medium => 15,
            BehaviorSeverity::High => 25,
            BehaviorSeverity::Critical => 40,
        };
        // 根据置信度调整
        score = (score as f64 * behavior.confidence) as u32;
    }

    // 归一化到 0-100
    score.min(100)
}

/// 生成总体评估
fn generate_assessment(risk_score: u32, behaviors: &[SuspiciousBehavior]) -> String {
    if behaviors.is_empty() {
        return "未检测到可疑行为特征".to_string();
    }

    let categories: Vec<&str> = behaviors.iter()
        .map(|b| match b.category {
            BehaviorCategory::Persistence => "持久化",
            BehaviorCategory::DefenseEvasion => "防御规避",
            BehaviorCategory::NetworkCommunication => "网络通信",
            BehaviorCategory::InformationStealing => "信息窃取",
            BehaviorCategory::Destruction => "破坏行为",
            BehaviorCategory::PrivilegeEscalation => "权限提升",
            BehaviorCategory::Execution => "执行/下载",
            BehaviorCategory::Collection => "信息收集",
            BehaviorCategory::CredentialAccess => "凭据访问",
            BehaviorCategory::LateralMovement => "横向移动",
            BehaviorCategory::Other => "其他",
        })
        .collect();

    let has_critical = behaviors.iter().any(|b| b.severity == BehaviorSeverity::Critical);
    let has_high = behaviors.iter().any(|b| b.severity == BehaviorSeverity::High);

    let risk_level = if has_critical {
        "极高风险"
    } else if has_high {
        "高风险"
    } else if risk_score > 30 {
        "中风险"
    } else {
        "低风险"
    };

    format!(
        "{} - 检测到 {} 类可疑行为 ({})，风险评分: {}/100",
        risk_level,
        behaviors.len(),
        categories.join(", "),
        risk_score
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_strings_empty() {
        let strings = extract_strings(&[]);
        assert!(strings.is_empty());
    }

    #[test]
    fn test_extract_strings_normal() {
        let data = b"Hello World\x00TestString\x00AnotherOne";
        let strings = extract_strings(data);
        assert!(strings.len() >= 3);
    }

    #[test]
    fn test_analyze_text_file() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        writeln!(tmp, "This is a normal text file").unwrap();
        let result = analyze(tmp.path()).unwrap();
        assert!(result.risk_score == 0);
        assert!(result.suspicious_behaviors.is_empty());
    }

    #[test]
    fn test_analyze_suspicious_file() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        writeln!(tmp, "This file contains IsDebuggerPresent and CreateRemoteThread and VirtualAllocEx and WriteProcessMemory").unwrap();
        let result = analyze(tmp.path()).unwrap();
        assert!(!result.suspicious_behaviors.is_empty());
        assert!(result.risk_score > 0);
    }
}

#[cfg(test)]
extern crate tempfile;