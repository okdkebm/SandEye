// Package github_scanner 提供 GitHub Release 安全扫描功能
// 对标 360 的下载保护和开源软件安全检测
package github_scanner

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/google/go-github/v62/github"
	"github.com/safeguard/safeguard-scanner/pkg/reputation"
	"golang.org/x/oauth2"
)

// ScanResult GitHub Release 扫描结果
type ScanResult struct {
	RepoOwner    string          `json:"repo_owner"`
	RepoName     string          `json:"repo_name"`
	ReleaseTag   string          `json:"release_tag"`
	ReleaseName  string          `json:"release_name"`
	IsPreRelease bool            `json:"is_prerelease"`
	TotalAssets  int             `json:"total_assets"`
	ScannedAt    string          `json:"scanned_at"`
	AssetResults []AssetScanResult `json:"asset_results"`
	OverallRisk  string          `json:"overall_risk"` // safe, low, medium, high, critical
	RepoHealth   RepoHealth      `json:"repo_health"`
	Summary      string          `json:"summary"`
}

// AssetScanResult 单个资产扫描结果
type AssetScanResult struct {
	AssetName      string `json:"asset_name"`
	AssetSize      int64  `json:"asset_size"`
	DownloadURL    string `json:"download_url"`
	ContentType    string `json:"content_type"`
	Downloads      int    `json:"downloads"`
	RiskLevel      string `json:"risk_level"`
	SuspiciousExt  bool   `json:"suspicious_extension"`
	Reputation     reputation.ReputationLevel `json:"reputation"`
	ReputationDesc string `json:"reputation_desc"`
	Warning        string `json:"warning,omitempty"`
}

// RepoHealth 仓库健康状态
type RepoHealth struct {
	Stars           int       `json:"stars"`
	Forks           int       `json:"forks"`
	OpenIssues      int       `json:"open_issues"`
	Watchers        int       `json:"watchers"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	PushedAt        time.Time `json:"pushed_at"`
	HasWiki         bool      `json:"has_wiki"`
	HasPages        bool      `json:"has_pages"`
	License         string    `json:"license,omitempty"`
	DefaultBranch   string    `json:"default_branch"`
	Archived        bool      `json:"archived"`
	Disabled        bool      `json:"disabled"`
	IsFork          bool      `json:"is_fork"`
	Description     string    `json:"description,omitempty"`
	Topics          []string  `json:"topics,omitempty"`
	HealthScore     int       `json:"health_score"` // 0-100
}

// Scanner GitHub Release 扫描器
type Scanner struct {
	githubClient     *github.Client
	reputationChecker *reputation.ReputationChecker
	owner            string
	repo             string
}

// NewScanner 创建新的 GitHub Release 扫描器
func NewScanner(token, owner, repo string) *Scanner {
	ts := oauth2.StaticTokenSource(
		&oauth2.Token{AccessToken: token},
	)
	tc := oauth2.NewClient(context.Background(), ts)
	client := github.NewClient(tc)

	return &Scanner{
		githubClient:      client,
		reputationChecker: reputation.NewReputationChecker(),
		owner:             owner,
		repo:              repo,
	}
}

// NewScannerWithToken 从环境变量创建扫描器
func NewScannerWithToken(owner, repo string) (*Scanner, error) {
	// 无需 token 也可使用 (未认证模式有速率限制)
	client := github.NewClient(nil)

	return &Scanner{
		githubClient:      client,
		reputationChecker: reputation.NewReputationChecker(),
		owner:             owner,
		repo:              repo,
	}, nil
}

// ScanLatestRelease 扫描最新 Release
func (s *Scanner) ScanLatestRelease() (*ScanResult, error) {
	release, _, err := s.githubClient.Repositories.GetLatestRelease(
		context.Background(), s.owner, s.repo,
	)
	if err != nil {
		return nil, fmt.Errorf("获取最新 Release 失败: %w", err)
	}

	return s.scanRelease(release), nil
}

// ScanReleaseByTag 扫描指定标签的 Release
func (s *Scanner) ScanReleaseByTag(tag string) (*ScanResult, error) {
	release, _, err := s.githubClient.Repositories.GetReleaseByTag(
		context.Background(), s.owner, s.repo, tag,
	)
	if err != nil {
		return nil, fmt.Errorf("获取 Release %s 失败: %w", tag, err)
	}

	return s.scanRelease(release), nil
}

// ScanAllReleases 扫描所有 Release
func (s *Scanner) ScanAllReleases() ([]*ScanResult, error) {
	opt := &github.ListOptions{PerPage: 100}
	var allReleases []*github.RepositoryRelease

	for {
		releases, resp, err := s.githubClient.Repositories.ListReleases(
			context.Background(), s.owner, s.repo, opt,
		)
		if err != nil {
			return nil, fmt.Errorf("获取 Release 列表失败: %w", err)
		}
		allReleases = append(allReleases, releases...)
		if resp.NextPage == 0 {
			break
		}
		opt.Page = resp.NextPage
	}

	var results []*ScanResult
	for _, release := range allReleases {
		results = append(results, s.scanRelease(release))
	}

	return results, nil
}

// 扫描单个 Release
func (s *Scanner) scanRelease(release *github.RepositoryRelease) *ScanResult {
	result := &ScanResult{
		RepoOwner:    s.owner,
		RepoName:     s.repo,
		ReleaseTag:   release.GetTagName(),
		ReleaseName:  release.GetName(),
		IsPreRelease: release.GetPrerelease(),
		TotalAssets:  len(release.Assets),
		ScannedAt:    time.Now().Format(time.RFC3339),
		AssetResults: make([]AssetScanResult, 0),
	}

	// 扫描每个资产
	for _, asset := range release.Assets {
		assetResult := s.scanAsset(asset)
		result.AssetResults = append(result.AssetResults, assetResult)
	}

	// 检查仓库健康状态
	repo, _, err := s.githubClient.Repositories.Get(
		context.Background(), s.owner, s.repo,
	)
	if err == nil {
		result.RepoHealth = s.assessRepoHealth(repo)
	}

	// 计算总体风险
	result.OverallRisk = s.calculateOverallRisk(result)
	result.Summary = s.generateSummary(result)

	return result
}

// 扫描单个资产
func (s *Scanner) scanAsset(asset *github.ReleaseAsset) AssetScanResult {
	result := AssetScanResult{
		AssetName:   asset.GetName(),
		AssetSize:   asset.GetSize(),
		DownloadURL: asset.GetBrowserDownloadURL(),
		ContentType: asset.GetContentType(),
		Downloads:   asset.GetDownloadCount(),
		RiskLevel:   "safe",
	}

	// 检查文件扩展名
	nameLower := strings.ToLower(asset.GetName())
	suspiciousExts := []string{".exe", ".dll", ".scr", ".msi", ".vbs", ".ps1",
		".bat", ".cmd", ".jar", ".apk", ".appimage"}

	for _, ext := range suspiciousExts {
		if strings.HasSuffix(nameLower, ext) {
			result.SuspiciousExt = true
			result.RiskLevel = "medium"
			result.Warning = fmt.Sprintf("包含可执行文件类型: %s", ext)
			break
		}
	}

	// 检查双扩展名
	if strings.Count(asset.GetName(), ".") > 1 {
		parts := strings.Split(asset.GetName(), ".")
		for _, part := range parts[:len(parts)-1] {
			lowPart := "." + strings.ToLower(part)
			for _, ext := range suspiciousExts {
				if lowPart == ext {
					result.SuspiciousExt = true
					result.RiskLevel = "high"
					result.Warning = fmt.Sprintf("双扩展名混淆: %s", asset.GetName())
					break
				}
			}
		}
	}

	// URL 信誉检查
	urlResult := s.reputationChecker.CheckDownloadURL(asset.GetBrowserDownloadURL())
	result.Reputation = urlResult.Reputation
	result.ReputationDesc = urlResult.Reputation.String()

	if urlResult.Reputation == reputation.ReputationMalicious {
		result.RiskLevel = "critical"
		result.Warning = "下载 URL 信誉检测为恶意"
	} else if urlResult.Reputation == reputation.ReputationSuspicious {
		if result.RiskLevel == "safe" {
			result.RiskLevel = "medium"
		}
		if result.Warning == "" {
			result.Warning = "下载 URL 信誉检测为可疑"
		}
	}

	// 检查文件大小异常 (超大文件)
	if asset.GetSize() > 500*1024*1024 { // 500MB
		result.RiskLevel = "medium"
		result.Warning = "文件体积异常过大"
	}

	// 检查文件大小异常 (极小文件但声称是安装包)
	if asset.GetSize() < 1024 && (strings.HasSuffix(nameLower, ".exe") ||
		strings.HasSuffix(nameLower, ".msi")) {
		result.RiskLevel = "high"
		result.Warning = "可执行文件体积异常小，可能是恶意构造"
	}

	return result
}

// 评估仓库健康状态
func (s *Scanner) assessRepoHealth(repo *github.Repository) RepoHealth {
	health := RepoHealth{
		Stars:         repo.GetStargazersCount(),
		Forks:         repo.GetForksCount(),
		OpenIssues:    repo.GetOpenIssuesCount(),
		Watchers:      repo.GetWatchersCount(),
		CreatedAt:     repo.GetCreatedAt().Time,
		UpdatedAt:     repo.GetUpdatedAt().Time,
		PushedAt:      repo.GetPushedAt().Time,
		HasWiki:       repo.GetHasWiki(),
		HasPages:      repo.GetHasPages(),
		License:       repo.GetLicense().GetSPDXID(),
		DefaultBranch: repo.GetDefaultBranch(),
		Archived:      repo.GetArchived(),
		Disabled:      repo.GetDisabled(),
		IsFork:        repo.GetFork(),
		Description:   repo.GetDescription(),
		Topics:        repo.Topics,
	}

	// 计算健康评分
	score := 50 // 基础分

	// 星标数
	if health.Stars > 10000 {
		score += 30
	} else if health.Stars > 1000 {
		score += 20
	} else if health.Stars > 100 {
		score += 10
	} else if health.Stars > 10 {
		score += 5
	}

	// Fork 数
	if health.Forks > 1000 {
		score += 10
	} else if health.Forks > 100 {
		score += 5
	}

	// 仓库年龄 (越老越可信)
	age := time.Since(health.CreatedAt)
	if age > 5*365*24*time.Hour {
		score += 10
	} else if age > 2*365*24*time.Hour {
		score += 5
	}

	// 最近更新
	lastUpdate := time.Since(health.PushedAt)
	if lastUpdate < 30*24*time.Hour {
		score += 10
	} else if lastUpdate < 90*24*time.Hour {
		score += 5
	}

	// 许可证
	if health.License != "" && health.License != "NOASSERTION" {
		score += 5
	}

	// 是否归档/禁用
	if health.Archived {
		score -= 20
	}
	if health.Disabled {
		score -= 30
	}

	// 是否 Fork
	if health.IsFork {
		score -= 10
	}

	// 限制范围
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	health.HealthScore = score

	return health
}

// 计算总体风险
func (s *Scanner) calculateOverallRisk(result *ScanResult) string {
	hasCritical := false
	hasHigh := false
	hasMedium := false

	for _, asset := range result.AssetResults {
		switch asset.RiskLevel {
		case "critical":
			hasCritical = true
		case "high":
			hasHigh = true
		case "medium":
			hasMedium = true
		}
	}

	// 仓库健康度低也增加风险
	if result.RepoHealth.HealthScore < 30 {
		hasMedium = true
	}

	// 预发布版本增加风险
	if result.IsPreRelease && (hasMedium || hasHigh) {
		hasHigh = true
	}

	switch {
	case hasCritical:
		return "critical"
	case hasHigh:
		return "high"
	case hasMedium:
		return "medium"
	default:
		return "safe"
	}
}

// 生成摘要
func (s *Scanner) generateSummary(result *ScanResult) string {
	riskStr := result.OverallRisk
	assetCount := len(result.AssetResults)
	suspiciousCount := 0
	for _, a := range result.AssetResults {
		if a.RiskLevel != "safe" {
			suspiciousCount++
		}
	}

	summary := fmt.Sprintf("仓库 %s/%s ", s.owner, s.repo)
	if result.RepoHealth.HealthScore >= 70 {
		summary += "健康度良好"
	} else if result.RepoHealth.HealthScore >= 40 {
		summary += "健康度一般"
	} else {
		summary += "健康度较低"
	}

	summary += fmt.Sprintf(" | Release: %s", result.ReleaseTag)
	summary += fmt.Sprintf(" | 资产: %d 个", assetCount)
	if suspiciousCount > 0 {
		summary += fmt.Sprintf(" | 可疑: %d 个", suspiciousCount)
	}
	summary += fmt.Sprintf(" | 总体风险: %s", riskStr)

	return summary
}

// ScanGitHubDownloadURL 扫描 GitHub 下载链接
// 兼容现有的扫描接口
func ScanGitHubDownloadURL(downloadURL string) *AssetScanResult {
	checker := reputation.NewReputationChecker()
	urlResult := checker.CheckDownloadURL(downloadURL)

	result := &AssetScanResult{
		DownloadURL:    downloadURL,
		RiskLevel:      "safe",
		Reputation:     urlResult.Reputation,
		ReputationDesc: urlResult.Reputation.String(),
	}

	if urlResult.Reputation == reputation.ReputationMalicious {
		result.RiskLevel = "critical"
		result.Warning = "URL 信誉检测为恶意"
	} else if urlResult.Reputation == reputation.ReputationSuspicious {
		result.RiskLevel = "medium"
		result.Warning = "URL 信誉检测为可疑"
	}

	// 从 URL 中提取文件名
	parts := strings.Split(downloadURL, "/")
	if len(parts) > 0 {
		result.AssetName = parts[len(parts)-1]
	}

	log.Printf("GitHub 下载链接扫描完成: %s -> %s", downloadURL, result.RiskLevel)
	return result
}