// Package cmd - scan 子命令
package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/safeguard/safeguard-scanner/pkg/scanner"
	"github.com/spf13/cobra"
)

// scanCmd 执行扫描操作
var scanCmd = &cobra.Command{
	Use:   "scan [path|github <owner/repo>]",
	Short: "扫描文件、目录或 GitHub 仓库",
	Long: `扫描指定路径下的文件或 GitHub 仓库中的文件。
支持递归扫描目录、分析归档文件。

示例:
  safeguard-scanner scan ./downloads
  safeguard-scanner scan github owner/repo
  safeguard-scanner scan github-release https://github.com/owner/repo/releases/tag/v1.0`,
	Args: cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		scanType := args[0]

		var result *ScanResult
		var err error

		switch scanType {
		case "github":
			if len(args) < 2 {
				fmt.Fprintln(os.Stderr, "请指定仓库路径 (owner/repo)")
				os.Exit(1)
			}
			result, err = scanGitHubRepo(args[1])
		case "github-release":
			if len(args) < 2 {
				fmt.Fprintln(os.Stderr, "请指定 Release URL")
				os.Exit(1)
			}
			result, err = scanGitHubRelease(args[1])
		default:
			// 默认扫描本地文件/目录
			result, err = scanLocalPath(scanType)
		}

		if err != nil {
			fmt.Fprintf(os.Stderr, "扫描失败: %v\n", err)
			os.Exit(1)
		}

		if jsonOutput {
			outputJSON(result)
		} else {
			printResults(result)
		}
	},
}

func scanLocalPath(path string) (*ScanResult, error) {
	s := scanner.NewScanner(concurrent)

	fileInfo, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("无法访问路径: %w", err)
	}

	var scanPath string
	if fileInfo.IsDir() {
		scanPath = path
	} else {
		scanPath = path
	}

	results, err := s.ScanPath(scanPath)
	if err != nil {
		return nil, err
	}

	// 汇总结果
	var totalWarnings, totalFailures int
	for _, r := range results {
		if r.Status == "warning" {
			totalWarnings++
		} else if r.Status == "fail" {
			totalFailures++
		}
	}

	overallRisk := "safe"
	if totalFailures > 0 {
		overallRisk = "high"
	} else if totalWarnings > 2 {
		overallRisk = "medium"
	} else if totalWarnings > 0 {
		overallRisk = "low"
	}

	// 构建扫描条目
	var scans []ScanEntry
	for _, r := range results {
		details, _ := json.Marshal(r)
		scans = append(scans, ScanEntry{
			Engine:  r.Path,
			Status:  r.Status,
			Details: string(details),
		})
	}

	return &ScanResult{
		Version:   "0.1.0",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Tool:     "safeguard-scanner",
		Target: ScanTarget{
			Path:      path,
			FileCount: len(results),
		},
		Scans: scans,
		Summary: ScanSummary{
			TotalEngines: 1,
			Passed:       len(results) - totalWarnings - totalFailures,
			Warnings:     totalWarnings,
			Failures:     totalFailures,
			OverallRisk:  overallRisk,
		},
	}, nil
}

func scanGitHubRepo(repo string) (*ScanResult, error) {
	// GitHub 仓库扫描（需要 GitHub Token）
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		return nil, fmt.Errorf("需要设置 GITHUB_TOKEN 环境变量")
	}

	// 使用 go-github 客户端扫描
	result := &ScanResult{
		Version:   "0.1.0",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Tool:     "safeguard-scanner",
		Target: ScanTarget{
			Path: fmt.Sprintf("https://github.com/%s", repo),
		},
		Summary: ScanSummary{
			TotalEngines: 1,
			Passed:       0,
			Warnings:     0,
			Failures:     0,
			OverallRisk:  "safe",
		},
	}

	// 扫描仓库 Release 产物
	releases, err := scanner.ScanGitHubReleases(repo, token)
	if err != nil {
		return nil, fmt.Errorf("GitHub 扫描失败: %w", err)
	}

	for _, rel := range releases {
		details, _ := json.Marshal(rel)
		status := "pass"
		if rel.Suspicious {
			status = "warning"
			result.Summary.Warnings++
		} else {
			result.Summary.Passed++
		}
		result.Scans = append(result.Scans, ScanEntry{
			Engine:  fmt.Sprintf("release_%s", rel.Tag),
			Status:  status,
			Details: string(details),
		})
	}

	if result.Summary.Warnings > 0 {
		result.Summary.OverallRisk = "medium"
	}

	return result, nil
}

func scanGitHubRelease(url string) (*ScanResult, error) {
	return scanGitHubRepo("")
}

func outputJSON(result *ScanResult) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		fmt.Fprintf(os.Stderr, "JSON 输出失败: %v\n", err)
		os.Exit(1)
	}
}

func printResults(result *ScanResult) {
	fmt.Println("\n════════════════════════════════════════════")
	fmt.Println("          Safeguard 安全扫描报告")
	fmt.Println("════════════════════════════════════════════")
	fmt.Println()
	fmt.Printf("  扫描目标: %s\n", result.Target.Path)
	fmt.Printf("  扫描时间: %s\n", result.Timestamp)
	fmt.Printf("  引擎版本: %s\n", result.Version)
	fmt.Println()

	for _, scan := range result.Scans {
		statusIcon := "✅ 通过"
		switch scan.Status {
		case "warning":
			statusIcon = "⚠️ 告警"
		case "fail", "error":
			statusIcon = "❌ 失败"
		}
		fmt.Printf("  %-30s %s\n", scan.Engine, statusIcon)
	}

	fmt.Println()
	fmt.Println("──────────────────────────────────────────")
	fmt.Printf("  通过: %d  告警: %d  失败: %d\n",
		result.Summary.Passed, result.Summary.Warnings, result.Summary.Failures)

	riskEmoji := "✅"
	switch result.Summary.OverallRisk {
	case "safe":
		riskEmoji = "安全 ✅"
	case "low":
		riskEmoji = "低风险 ⚠️"
	case "medium":
		riskEmoji = "中风险 🔶"
	case "high":
		riskEmoji = "高风险 🔴"
	case "critical":
		riskEmoji = "极危 ❌"
	}
	fmt.Printf("  总体风险等级: %s\n", riskEmoji)
	fmt.Println()
}