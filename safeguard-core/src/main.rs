//! Safeguard Core CLI - 命令行入口
//!
//! 使用方式:
//!   safeguard-core check <file>          # 检测文件安全
//!   safeguard-core hash <file>           # 计算哈希值
//!   safeguard-core analyze <file>        # 分析二进制文件
//!   safeguard-core extract <archive>     # 分析归档文件

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "safeguard-core", version, about = "Safeguard 安全分析引擎")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 对文件执行完整安全检查
    Check {
        /// 要检查的文件路径
        file: PathBuf,
        /// 输出 JSON 格式结果
        #[arg(long, short)]
        json: bool,
    },
    /// 计算文件哈希值
    Hash {
        /// 文件路径
        file: PathBuf,
        /// 哈希算法 (sha256, sha512, md5, blake3)
        #[arg(long, short, default_value = "sha256")]
        algorithm: String,
    },
    /// 分析二进制文件结构
    Analyze {
        /// 二进制文件路径
        file: PathBuf,
    },
    /// 分析归档文件内容
    Extract {
        /// 归档文件路径
        file: PathBuf,
        /// 列出归档内容
        #[arg(long, short, default_value_t = true)]
        list: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    let cli = Cli::parse();

    match cli.command {
        Commands::Check { file, json } => {
            let result = safeguard_core::scan_file(&file)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                print_scan_result(&result, &file);
            }
        }
        Commands::Hash { file, algorithm } => {
            let hashes = safeguard_core::hash::compute_hashes(&file)?;
            match algorithm.to_lowercase().as_str() {
                "sha256" => println!("{}", hashes.sha256),
                "sha512" => println!("{}", hashes.sha512),
                "md5" => println!("{}", hashes.md5),
                "blake3" => println!("{}", hashes.blake3),
                _ => {
                    eprintln!("不支持的哈希算法: {}", algorithm);
                    eprintln!("支持的算法: sha256, sha512, md5, blake3");
                }
            }
        }
        Commands::Analyze { file } => {
            let result = safeguard_core::binary::analyze(&file)?;
            println!("二进制文件分析结果:");
            println!("  文件格式: {}", result.format);
            println!("  架构: {}", result.architecture);
            println!("  编译时间戳: {}", result.compile_timestamp);
            println!("  {}可疑: {}", if result.suspicious { "⚠ " } else { "  " }, result.suspicious_reason);
            if !result.interesting_strings.is_empty() {
                println!("  发现可疑字符串:");
                for s in &result.interesting_strings {
                    println!("    - {}", s);
                }
            }
        }
        Commands::Extract { file, list: _ } => {
            let result = safeguard_core::archive::analyze(&file)?;
            println!("归档文件分析结果:");
            println!("  格式: {}", result.format);
            println!("  文件数: {}", result.file_count);
            println!("  总大小: {} bytes", result.total_size);
            println!("  压缩比: {:.1}%", result.compression_ratio * 100.0);
            if result.suspicious_files > 0 {
                println!("  ⚠ 发现 {} 个可疑文件", result.suspicious_files);
            }
            if !result.suspicious_entries.is_empty() {
                println!("  可疑条目:");
                for entry in &result.suspicious_entries {
                    println!("    - {}: {}", entry.path, entry.reason);
                }
            }
        }
    }

    Ok(())
}

/// 打印扫描结果到终端
fn print_scan_result(result: &safeguard_core::ScanResult, file: &std::path::Path) {
    use colored::Colorize;

    println!("\n{}", "════════════════════════════════════════════".bright_blue());
    println!("{}", "          Safeguard 安全扫描报告".bright_blue().bold());
    println!("{}", "════════════════════════════════════════════".bright_blue());
    println!();
    println!("{}: {}", "扫描目标".bright_white(), file.display());
    println!("{}: {}", "扫描时间".bright_white(), result.timestamp);
    println!("{}: v{}", "引擎版本".bright_white(), result.version);
    println!();

    for scan in &result.scans {
        let status_str = match scan.status {
            safeguard_core::ScanStatus::Pass | safeguard_core::ScanStatus::Clean => "✅ 通过".green(),
            safeguard_core::ScanStatus::Warning => "⚠️ 告警".yellow(),
            safeguard_core::ScanStatus::Fail => "❌ 失败".red(),
            safeguard_core::ScanStatus::Error => "💥 错误".red(),
        };
        println!("  {}  {}", scan.engine.pad_to_width(22), status_str);
    }

    println!();
    println!("{}", "──────────────────────────────────────────".bright_black());
    println!(
        "{}  {}  {}  {}",
        format!("通过: {}", result.summary.passed).green(),
        format!("告警: {}", result.summary.warnings).yellow(),
        format!("失败: {}", result.summary.failures).red(),
        format!("错误: {}", result.summary.errors).red(),
    );

    let risk_str = match &result.summary.overall_risk {
        safeguard_core::RiskLevel::Safe => "安全 ✅".green().bold(),
        safeguard_core::RiskLevel::Low => "低风险 ⚠️".yellow().bold(),
        safeguard_core::RiskLevel::Medium => "中风险 🔶".yellow().bold(),
        safeguard_core::RiskLevel::High => "高风险 🔴".red().bold(),
        safeguard_core::RiskLevel::Critical => "极危 ❌".red().bold(),
    };
    println!("{} {}", "总体风险等级:".bright_white().bold(), risk_str);

    if !result.recommendations.is_empty() {
        println!();
        println!("{}", "建议:".bright_white().bold());
        for rec in &result.recommendations {
            println!("  • {}", rec);
        }
    }
    println!();
}

trait PadToWidth {
    fn pad_to_width(&self, width: usize) -> String;
}

impl PadToWidth for str {
    fn pad_to_width(&self, width: usize) -> String {
        let mut s = self.to_string();
        if s.len() < width {
            s.push_str(&" ".repeat(width - s.len()));
        }
        s
    }
}