// Package reputation 提供 URL/域名/IP 信誉检测功能
// 对标 360 的网址云检测和下载保护
package reputation

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ReputationLevel 信誉等级
type ReputationLevel int

const (
	ReputationUnknown    ReputationLevel = 0
	ReputationTrusted    ReputationLevel = 1
	ReputationSuspicious ReputationLevel = 2
	ReputationMalicious  ReputationLevel = 3
)

func (r ReputationLevel) String() string {
	switch r {
	case ReputationTrusted:
		return "trusted"
	case ReputationSuspicious:
		return "suspicious"
	case ReputationMalicious:
		return "malicious"
	default:
		return "unknown"
	}
}

// ReputationResult 信誉检测结果
type ReputationResult struct {
	Target         string          `json:"target"`
	TargetType     string          `json:"target_type"` // url, domain, ip
	Reputation     ReputationLevel `json:"reputation"`
	RiskScore      int             `json:"risk_score"` // 0-100
	ThreatType     string          `json:"threat_type,omitempty"`
	ThreatCategory string          `json:"threat_category,omitempty"`
	Details        []string        `json:"details"`
	CheckTime      string          `json:"check_time"`
	Source         string          `json:"source"`
}

// ReputationChecker 信誉检测器
type ReputationChecker struct {
	// 已知恶意域名列表 (简化版，实际应从外部源加载)
	maliciousDomains map[string]bool
	// 已知恶意 IP 列表
	maliciousIPs map[string]bool
	// 已知可信域名
	trustedDomains map[string]bool
	// 黑名单哈希
	maliciousURLHashes map[string]bool
	mu                 sync.RWMutex
}

// NewReputationChecker 创建信誉检测器
func NewReputationChecker() *ReputationChecker {
	checker := &ReputationChecker{
		maliciousDomains:   make(map[string]bool),
		maliciousIPs:       make(map[string]bool),
		trustedDomains:     make(map[string]bool),
		maliciousURLHashes: make(map[string]bool),
	}
	checker.loadBuiltinLists()
	return checker
}

// 加载内置信誉列表
func (c *ReputationChecker) loadBuiltinLists() {
	// 可信域名 (CDN, 知名软件源)
	trusted := []string{
		"github.com", "raw.githubusercontent.com", "githubusercontent.com",
		"gitlab.com", "bitbucket.org",
		"microsoft.com", "windows.com", "azure.com",
		"apple.com", "icloud.com",
		"google.com", "googleapis.com", "gstatic.com",
		"cloudflare.com", "cloudflarecdn.com",
		"npmjs.org", "npmjs.com", "unpkg.com",
		"pypi.org", "python.org", "pypi.python.org",
		"crates.io", "rust-lang.org",
		"docker.com", "docker.io",
		"debian.org", "ubuntu.com", "redhat.com",
		"nodejs.org", "nginx.org", "apache.org",
		"kernel.org", "gnu.org",
		"sourceforge.net", "sourceware.org",
		"oracle.com", "ibm.com", "cisco.com",
		"adobe.com", "intel.com", "amd.com",
		"amazon.com", "amazonaws.com", "aws.amazon.com",
		"npmregistry.com", "yarnpkg.com",
		"nuget.org", "dotnet.microsoft.com",
		"jfrog.com", "bintray.com",
		"sonatype.com", "maven.org", "maven.apache.org",
		"rubygems.org", "gemfury.com",
		"packagist.org", "composer.org",
		"cpan.org", "perl.org",
		"hackage.haskell.org", "stackage.org",
		"anaconda.org", "conda.io",
		"flatpak.org", "snapcraft.io",
		"chocolatey.org", "scoop.sh",
		"brew.sh", "macports.org",
		"cygwin.com", "msys2.org",
		"opensuse.org", "fedoraproject.org", "centos.org",
		"archlinux.org", "gentoo.org", "alpinelinux.org",
		"freebsd.org", "openbsd.org", "netbsd.org",
		"mysql.com", "postgresql.org", "mongodb.com",
		"redis.io", "elastic.co", "rabbitmq.com",
		"nginx.com", "traefik.io", "haproxy.org",
		"vaultproject.io", "consul.io", "nomadproject.io",
		"terraform.io", "packer.io", "vagrantup.com",
		"docker.com", "kubernetes.io", "containerd.io",
		"grafana.com", "prometheus.io", "influxdata.com",
		"jenkins.io", "travis-ci.com", "circleci.com",
		"codecov.io", "sonarcloud.io", "snyk.io",
		"datadoghq.com", "newrelic.com", "splunk.com",
		"cloud.google.com", "console.aws.amazon.com", "portal.azure.com",
	}

	for _, d := range trusted {
		c.trustedDomains[strings.ToLower(d)] = true
	}

	// 已知恶意域名前缀 (示例，实际应从威胁情报源加载)
	maliciousPrefixes := []string{
		"malware", "phishing", "evil", "hack", "crack", "warez",
		"porn", "xxx", "gambling", "casino", "pharma",
		"spam", "scam", "fraud", "fake", "counterfeit",
	}
	for _, p := range maliciousPrefixes {
		c.maliciousDomains[p] = true
	}

	// 已知恶意 IP 段 (示例)
	maliciousIPRanges := []string{
		"10.0.0.0/8",    // 内网地址，不应出现在下载链接中
		"172.16.0.0/12",  // 内网地址
		"192.168.0.0/16", // 内网地址
		"127.0.0.0/8",    // 本地地址
	}
	for _, r := range maliciousIPRanges {
		_, cidr, err := net.ParseCIDR(r)
		if err == nil {
			// 存储 CIDR 字符串
			c.maliciousIPs[cidr.String()] = true
		}
	}
}

// CheckURL 检查 URL 信誉
func (c *ReputationChecker) CheckURL(rawURL string) ReputationResult {
	start := time.Now()
	result := ReputationResult{
		Target:     rawURL,
		TargetType: "url",
		Source:     "local_reputation_db",
		CheckTime:  start.Format(time.RFC3339),
		Reputation: ReputationUnknown,
	}

	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		result.Reputation = ReputationSuspicious
		result.RiskScore = 30
		result.Details = append(result.Details, "URL 格式异常")
		return result
	}

	hostname := parsedURL.Hostname()

	// 检查是否为 IP 地址
	ip := net.ParseIP(hostname)
	if ip != nil {
		result.TargetType = "ip"
		return c.CheckIP(hostname)
	}

	// 检查域名信誉
	domainResult := c.CheckDomain(hostname)
	result.Reputation = domainResult.Reputation
	result.RiskScore = domainResult.RiskScore
	result.ThreatType = domainResult.ThreatType
	result.ThreatCategory = domainResult.ThreatCategory
	result.Details = domainResult.Details

	// 检查 URL 路径中的可疑特征
	path := parsedURL.Path
	query := parsedURL.RawQuery

	suspiciousPathPatterns := []string{
		".exe", ".dll", ".scr", ".msi", ".vbs", ".ps1",
		".bat", ".cmd", ".jar", ".apk",
		"backdoor", "trojan", "hack", "crack", "keygen",
		"payload", "exploit", "shellcode",
		"malware", "virus", "worm", "rat",
	}

	for _, pattern := range suspiciousPathPatterns {
		if strings.Contains(strings.ToLower(path), pattern) {
			result.Details = append(result.Details,
				fmt.Sprintf("URL 路径包含可疑特征: %s", pattern))
			result.RiskScore += 10
		}
	}

	// 检查 URL 中的可疑参数
	suspiciousParams := []string{
		"cmd", "exec", "command", "download", "file",
		"redirect", "url", "link", "target",
	}

	for _, param := range suspiciousParams {
		if strings.Contains(strings.ToLower(query), param) {
			result.Details = append(result.Details,
				fmt.Sprintf("URL 参数包含可疑关键词: %s", param))
			result.RiskScore += 5
		}
	}

	// 检查 URL 哈希是否在黑名单中
	urlHash := sha256Hex(rawURL)
	if c.maliciousURLHashes[urlHash] {
		result.Reputation = ReputationMalicious
		result.RiskScore = 100
		result.ThreatType = "known_malicious_url"
		result.ThreatCategory = "url_blacklist"
		result.Details = append(result.Details, "URL 哈希匹配已知恶意 URL")
	}

	// 根据风险评分确定信誉等级
	if result.RiskScore >= 60 {
		result.Reputation = ReputationMalicious
	} else if result.RiskScore >= 30 {
		result.Reputation = ReputationSuspicious
	} else if result.RiskScore == 0 && result.Reputation == ReputationUnknown {
		// 如果在可信域名列表或没有发现风险
		if c.trustedDomains[strings.ToLower(hostname)] {
			result.Reputation = ReputationTrusted
			result.Details = append(result.Details, "域名在可信列表中")
		}
	}

	return result
}

// CheckDomain 检查域名信誉
func (c *ReputationChecker) CheckDomain(domain string) ReputationResult {
	result := ReputationResult{
		Target:     domain,
		TargetType: "domain",
		Source:     "local_reputation_db",
		CheckTime:  time.Now().Format(time.RFC3339),
		Reputation: ReputationUnknown,
	}

	domainLower := strings.ToLower(domain)

	// 检查是否在可信列表
	if c.trustedDomains[domainLower] {
		result.Reputation = ReputationTrusted
		result.Details = append(result.Details, "域名在可信白名单中")
		return result
	}

	// 检查域名中的可疑关键词
	domainParts := strings.Split(domainLower, ".")
	for _, part := range domainParts {
		if c.maliciousDomains[part] {
			result.Reputation = ReputationSuspicious
			result.RiskScore += 30
			result.Details = append(result.Details,
				fmt.Sprintf("域名包含可疑关键词: %s", part))
		}
	}

	// 检查域名长度 (长域名可能用于伪装)
	if len(domainLower) > 40 {
		result.RiskScore += 10
		result.Details = append(result.Details,
			fmt.Sprintf("域名过长 (%d 字符)，可能用于伪装", len(domainLower)))
	}

	// 检查子域名数量
	subdomainCount := len(strings.Split(domainLower, ".")) - 2
	if subdomainCount > 3 {
		result.RiskScore += 10
		result.Details = append(result.Details,
			fmt.Sprintf("子域名数量过多 (%d 级)，可能为恶意构造", subdomainCount))
	}

	// 检查域名中的数字分布 (恶意域名常包含大量数字)
	digitCount := 0
	for _, c := range domainLower {
		if c >= '0' && c <= '9' {
			digitCount++
		}
	}
	if digitCount > len(domainLower)/3 {
		result.RiskScore += 10
		result.Details = append(result.Details, "域名中数字比例过高")
	}

	// 检查域名是否包含连字符 (恶意域名常用)
	if strings.Contains(domainLower, "--") {
		result.RiskScore += 10
		result.Details = append(result.Details, "域名包含多个连字符")
	}

	// 检查 TLD
	suspiciousTLDs := []string{".xyz", ".top", ".pw", ".club", ".tk", ".ml", ".ga", ".cf"}
	for _, tld := range suspiciousTLDs {
		if strings.HasSuffix(domainLower, tld) {
			result.RiskScore += 10
			result.Details = append(result.Details,
				fmt.Sprintf("使用可疑顶级域名: %s", tld))
		}
	}

	// 检查域名是否类似知名网站 (域名仿冒/钓鱼)
	knownSites := []string{
		"google", "facebook", "twitter", "instagram", "linkedin",
		"microsoft", "apple", "amazon", "netflix", "paypal",
		"bank", "secure", "login", "account", "verify",
		"update", "support", "service", "help", "info",
	}
	for _, known := range knownSites {
		if strings.Contains(domainLower, known) &&
			!c.trustedDomains[domainLower] {
			// 检查是否为精确匹配
			if !strings.HasPrefix(domainLower, known+".") {
				result.RiskScore += 20
				result.ThreatType = "phishing"
				result.ThreatCategory = "domain_squatting"
				result.Details = append(result.Details,
					fmt.Sprintf("域名仿冒知名网站: %s (包含 %s)", domainLower, known))
			}
		}
	}

	// 风险等级映射
	if result.RiskScore >= 60 {
		result.Reputation = ReputationMalicious
	} else if result.RiskScore >= 20 {
		result.Reputation = ReputationSuspicious
	}

	return result
}

// CheckIP 检查 IP 地址信誉
func (c *ReputationChecker) CheckIP(ipStr string) ReputationResult {
	result := ReputationResult{
		Target:     ipStr,
		TargetType: "ip",
		Source:     "local_reputation_db",
		CheckTime:  time.Now().Format(time.RFC3339),
		Reputation: ReputationUnknown,
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		result.Reputation = ReputationSuspicious
		result.RiskScore = 50
		result.Details = append(result.Details, "无效的 IP 地址")
		return result
	}

	// 检查是否为私有 IP
	if ip.IsPrivate() {
		result.Reputation = ReputationSuspicious
		result.RiskScore = 40
		result.Details = append(result.Details,
			fmt.Sprintf("IP 地址 %s 为私有地址，公共下载不应使用", ipStr))
		return result
	}

	// 检查是否为环回地址
	if ip.IsLoopback() {
		result.Reputation = ReputationSuspicious
		result.RiskScore = 50
		result.Details = append(result.Details, "IP 地址为环回地址")
		return result
	}

	// 检查是否为多播地址
	if ip.IsMulticast() {
		result.Reputation = ReputationSuspicious
		result.RiskScore = 30
		result.Details = append(result.Details, "IP 地址为多播地址")
		return result
	}

	// 检查是否为未指定地址
	if ip.IsUnspecified() {
		result.Reputation = ReputationSuspicious
		result.RiskScore = 50
		result.Details = append(result.Details, "IP 地址为未指定地址")
		return result
	}

	// 检查常见恶意 IP 段
	for cidr := range c.maliciousIPs {
		_, network, err := net.ParseCIDR(cidr)
		if err == nil && network.Contains(ip) {
			result.Reputation = ReputationSuspicious
			result.RiskScore = 40
			result.Details = append(result.Details,
				fmt.Sprintf("IP %s 在可疑 IP 段 %s 中", ipStr, cidr))
			break
		}
	}

	result.Details = append(result.Details,
		fmt.Sprintf("IP %s 通过基本信誉检查", ipStr))
	return result
}

// CheckDownloadURL 增强的下载 URL 检查
// 专门用于检查从 GitHub 等开源平台下载的链接
func (c *ReputationChecker) CheckDownloadURL(downloadURL string) ReputationResult {
	result := c.CheckURL(downloadURL)

	// 额外检查：如果是 GitHub 原始链接，降低风险
	if strings.Contains(downloadURL, "github.com") ||
		strings.Contains(downloadURL, "raw.githubusercontent.com") {
		if result.Reputation >= ReputationSuspicious {
			result.RiskScore = result.RiskScore / 2
			if result.RiskScore < 20 {
				result.Reputation = ReputationTrusted
			}
		}
		result.Details = append(result.Details, "来源为 GitHub，降低风险等级")
	}

	// 检查文件扩展名
	extPattern := regexp.MustCompile(`\.(exe|dll|msi|scr|vbs|ps1|bat|sh|apk|jar|xapk)(\?|$|#)`)
	if extPattern.MatchString(downloadURL) {
		// 检查是否来自可信源
		if !strings.Contains(downloadURL, "github.com") &&
			!strings.Contains(downloadURL, "microsoft.com") &&
			!strings.Contains(downloadURL, "apple.com") &&
			!strings.Contains(downloadURL, "docker.com") {
			result.RiskScore += 10
			result.Details = append(result.Details,
				"可执行文件来自非可信来源")
		}
	}

	return result
}

// AddMaliciousURL 添加恶意 URL 到黑名单
func (c *ReputationChecker) AddMaliciousURL(rawURL string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maliciousURLHashes[sha256Hex(rawURL)] = true
}

// AddTrustedDomain 添加可信域名
func (c *ReputationChecker) AddTrustedDomain(domain string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.trustedDomains[strings.ToLower(domain)] = true
}

// sha256Hex 计算 SHA-256 哈希
func sha256Hex(data string) string {
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}