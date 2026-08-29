// Package ci 提供 CI/CD 集成功能
package ci

import "github.com/safeguard/safeguard-scanner/pkg/scanner"

// CIReport CI/CD 集成报告
type CIReport struct {
	Tool      string              `json:"tool"`
	Version   string              `json:"version"`
	Timestamp string              `json:"timestamp"`
	Target    string              `json:"target"`
	Summary   CISummary           `json:"summary"`
	Results   []scanner.ScanResult `json:"results,omitempty"`
}

// CISummary CI 扫描汇总
type CISummary struct {
	TotalFiles  int     `json:"total_files"`
	Passed      int     `json:"passed"`
	Warnings    int     `json:"warnings"`
	Failures    int     `json:"failures"`
	PassRate    float64 `json:"pass_rate"`
}

// GitHubActionsOutput 生成 GitHub Actions 输出
type GitHubActionsOutput struct {
	Annotations []GitHubAnnotation `json:"annotations"`
	Summary     string             `json:"summary"`
	Conclusion  string             `json:"conclusion"`
}

// GitHubAnnotation GitHub Actions 注解
type GitHubAnnotation struct {
	Title     string `json:"title"`
	Path      string `json:"path"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

// FormatGitHubActions 格式化 GitHub Actions 输出
func FormatGitHubActions(report CIReport) GitHubActionsOutput {
	output := GitHubActionsOutput{
		Annotations: make([]GitHubAnnotation, 0),
		Conclusion:  "success",
	}

	for _, r := range report.Results {
		if r.Status == "warning" || r.Status == "fail" {
			level := "warning"
			if r.Status == "fail" {
				level = "failure"
				output.Conclusion = "failure"
			}

			output.Annotations = append(output.Annotations, GitHubAnnotation{
				Title:   "Safeguard 安全扫描",
				Path:    r.Path,
				Level:   level,
				Message: r.Message,
			})
		}
	}

	output.Summary = formatSummary(report.Summary)
	return output
}

// CheckPassRate 检查通过率是否达标
func CheckPassRate(summary CISummary, threshold float64) bool {
	return summary.PassRate >= threshold
}

// formatSummary 格式化汇总信息
func formatSummary(summary CISummary) string {
	return ""
}

// NewCIReport 创建新的 CI 报告
func NewCIReport(target string, results []scanner.ScanResult) CIReport {
	var warnings, failures int
	for _, r := range results {
		switch r.Status {
		case "warning":
			warnings++
		case "fail", "error":
			failures++
		}
	}

	total := len(results)
	passed := total - warnings - failures
	passRate := 100.0
	if total > 0 {
		passRate = float64(passed) / float64(total) * 100.0
	}

	return CIReport{
		Tool:    "safeguard-scanner",
		Version: "0.1.0",
		Target:  target,
		Summary: CISummary{
			TotalFiles: total,
			Passed:     passed,
			Warnings:   warnings,
			Failures:   failures,
			PassRate:   passRate,
		},
		Results: results,
	}
}