// Package cmd - CI/CD 集成子命令
package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/safeguard/safeguard-scanner/pkg/ci"
	"github.com/safeguard/safeguard-scanner/pkg/scanner"
	"github.com/spf13/cobra"
)

// ciCmd 以 CI/CD 模式运行扫描
var ciCmd = &cobra.Command{
	Use:   "ci [path]",
	Short: "以 CI/CD 模式运行扫描",
	Long: `以 CI/CD 模式运行扫描，输出格式适合 CI/CD 流水线集成。
支持 GitHub Actions 和通用 CI 格式。

示例:
  safeguard-scanner ci ./downloaded-artifact
  safeguard-scanner ci --format github-actions ./release.zip`,
	Args: cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		path := "."
		if len(args) > 0 {
			path = args[0]
		}

		// 获取 CI 格式
		format, _ := cmd.Flags().GetString("format")
		if format == "" {
			format = "github-actions"
		}

		// 执行扫描
		s := scanner.NewScanner(concurrent)
		results, err := s.ScanPath(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "扫描失败: %v\n", err)
			os.Exit(1)
		}

		// 计算统计
		var warnings, failures int
		for _, r := range results {
			switch r.Status {
			case "warning":
				warnings++
			case "fail", "error":
				failures++
			}
		}

		// 构建 CI 报告
		report := ci.CIReport{
			Tool:     "safeguard-scanner",
			Version:  "0.1.0",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Target:   path,
			Summary: ci.CISummary{
				TotalFiles:  len(results),
				Warnings:    warnings,
				Failures:    failures,
				Passed:      len(results) - warnings - failures,
				PassRate:    calculatePassRate(len(results), warnings, failures),
			},
			Results: results,
		}

		// 根据格式输出
		switch format {
		case "github-actions":
			outputGitHubActions(report)
		default:
			outputJSONCI(report)
		}

		// 如果有失败，退出码为 1
		if failures > 0 {
			os.Exit(1)
		}
	},
}

func init() {
	ciCmd.Flags().String("format", "github-actions", "输出格式 (github-actions, json)")
}

func calculatePassRate(total, warnings, failures int) float64 {
	if total == 0 {
		return 100.0
	}
	return float64(total-warnings-failures) / float64(total) * 100.0
}

// outputGitHubActions 输出 GitHub Actions 格式
func outputGitHubActions(report ci.CIReport) {
	// GitHub Actions 的 warning/failure 注解
	for _, r := range report.Results {
		if r.Status == "warning" || r.Status == "fail" {
			level := "warning"
			if r.Status == "fail" {
				level = "error"
			}
			fmt.Printf("::%s file=%s,title=Safeguard 安全扫描::%s\n",
				level, r.Path, r.Message)
		}
	}

	// 输出摘要
	fmt.Printf("::notice title=Safeguard 扫描完成::通过 %d | 告警 %d | 失败 %d | 通过率 %.1f%%\n",
		report.Summary.Passed, report.Summary.Warnings, report.Summary.Failures, report.Summary.PassRate)

	// 设置输出变量
	fmt.Printf("safeguard-passed=%d\n", report.Summary.Passed)
	fmt.Printf("safeguard-warnings=%d\n", report.Summary.Warnings)
	fmt.Printf("safeguard-failures=%d\n", report.Summary.Failures)
	fmt.Printf("safeguard-pass-rate=%.1f\n", report.Summary.PassRate)

	// 设置环境变量
	fmt.Printf("SAFEGUARD_PASSED=%d\n", report.Summary.Passed)
	fmt.Printf("SAFEGUARD_WARNINGS=%d\n", report.Summary.Warnings)
	fmt.Printf("SAFEGUARD_FAILURES=%d\n", report.Summary.Failures)

	// 根据结果设置状态
	if report.Summary.Failures > 0 {
		os.Exit(1)
	}
}

// outputJSONCI 输出 JSON 格式的 CI 报告
func outputJSONCI(report ci.CIReport) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	encoder.Encode(report)
}