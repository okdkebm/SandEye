// Package cmd 提供命令行接口定义
package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	jsonOutput bool
	concurrent int
	verbose    bool
)

// rootCmd 是扫描器的根命令
var rootCmd = &cobra.Command{
	Use:   "safeguard-scanner",
	Short: "Safeguard 高性能安全扫描器",
	Long: `Safeguard Scanner 是一个高性能并发安全扫描工具。
支持本地文件扫描、GitHub 仓库扫描和 CI/CD 集成。

使用方法:
  safeguard-scanner scan <path>         扫描本地文件或目录
  safeguard-scanner scan github <repo>  扫描 GitHub 仓库
  safeguard-scanner ci                  以 CI/CD 模式运行`,
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Help()
	},
}

// Execute 执行根命令
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().BoolVarP(&jsonOutput, "json", "j", false, "以 JSON 格式输出结果")
	rootCmd.PersistentFlags().IntVarP(&concurrent, "concurrent", "c", 4, "并发扫描数量")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "详细输出模式")

	// 添加子命令
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(ciCmd)
	rootCmd.AddCommand(versionCmd)
}

// versionCmd 显示版本信息
var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "显示版本信息",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("safeguard-scanner v0.1.0")
	},
}

// ScanResult 统一的扫描结果结构
type ScanResult struct {
	Version     string            `json:"version"`
	Timestamp   string            `json:"timestamp"`
	Tool        string            `json:"tool"`
	Target      ScanTarget        `json:"target"`
	Scans       []ScanEntry       `json:"scans"`
	Summary     ScanSummary       `json:"summary"`
}

// ScanTarget 扫描目标信息
type ScanTarget struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	HashSHA256 string `json:"hash_sha256"`
	FileCount int    `json:"file_count,omitempty"`
}

// ScanEntry 单次扫描条目
type ScanEntry struct {
	Engine  string `json:"engine"`
	Status  string `json:"status"`
	Details string `json:"details"`
}

// ScanSummary 扫描汇总
type ScanSummary struct {
	TotalEngines int    `json:"total_engines"`
	Passed       int    `json:"passed"`
	Warnings     int    `json:"warnings"`
	Failures     int    `json:"failures"`
	OverallRisk  string `json:"overall_risk"`
}