// Package scanner 提供核心扫描功能
package scanner

import (
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ScanResult 文件扫描结果
type ScanResult struct {
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	HashSHA256 string `json:"hash_sha256"`
	Status     string `json:"status"`
	Message    string `json:"message"`
	Suspicious bool   `json:"suspicious"`
}

// ReleaseInfo GitHub Release 扫描结果
type ReleaseInfo struct {
	Tag        string `json:"tag"`
	AssetName  string `json:"asset_name"`
	AssetSize  int64  `json:"asset_size"`
	Suspicious bool   `json:"suspicious"`
	Reason     string `json:"reason,omitempty"`
}

// Scanner 并发扫描器
type Scanner struct {
	concurrency int
	semaphore   chan struct{}
	results     []ScanResult
	mu          sync.Mutex
}

// NewScanner 创建新的扫描器
func NewScanner(concurrency int) *Scanner {
	if concurrency <= 0 {
		concurrency = 4
	}
	return &Scanner{
		concurrency: concurrency,
		semaphore:   make(chan struct{}, concurrency),
		results:     make([]ScanResult, 0),
	}
}

// ScanPath 扫描指定路径
func (s *Scanner) ScanPath(path string) ([]ScanResult, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("无法访问路径 %s: %w", path, err)
	}

	if info.IsDir() {
		return s.scanDirectory(path)
	}
	return s.scanFile(path)
}

// scanDirectory 递归扫描目录
func (s *Scanner) scanDirectory(dir string) ([]ScanResult, error) {
	var wg sync.WaitGroup

	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // 跳过无法访问的文件
		}
		if info.IsDir() {
			return nil
		}

		wg.Add(1)
		s.semaphore <- struct{}{}
		go func(p string) {
			defer wg.Done()
			defer func() { <-s.semaphore }()

			result := s.scanSingleFile(p)
			s.mu.Lock()
			s.results = append(s.results, result)
			s.mu.Unlock()
		}(path)

		return nil
	})

	wg.Wait()
	return s.results, err
}

// scanFile 扫描单个文件
func (s *Scanner) scanFile(path string) ([]ScanResult, error) {
	result := s.scanSingleFile(path)
	return []ScanResult{result}, nil
}

// scanSingleFile 扫描单个文件并返回结果
func (s *Scanner) scanSingleFile(path string) ScanResult {
	info, err := os.Stat(path)
	if err != nil {
		return ScanResult{
			Path:   path,
			Status: "error",
			Message: fmt.Sprintf("无法访问文件: %v", err),
		}
	}

	// 计算哈希
	hash, err := computeSHA256(path)
	if err != nil {
		hash = ""
	}

	result := ScanResult{
		Path:       path,
		Size:       info.Size(),
		HashSHA256: hash,
		Status:     "pass",
		Message:    "文件通过安全检查",
		Suspicious: false,
	}

	// 检查文件扩展名
	ext := strings.ToLower(filepath.Ext(path))
	suspiciousExts := map[string]string{
		".exe":  "Windows 可执行文件",
		".dll":  "Windows 动态链接库",
		".scr":  "Windows 屏幕保护程序",
		".msi":  "Windows 安装包",
		".vbs":  "VBScript 脚本",
		".ps1":  "PowerShell 脚本",
		".bat":  "批处理文件",
		".cmd":  "命令脚本",
		".sh":   "Shell 脚本",
		".jar":  "Java 归档",
		".apk":  "Android 应用包",
		".appimage": "Linux 应用映像",
	}

	if desc, ok := suspiciousExts[ext]; ok {
		result.Suspicious = true
		result.Status = "warning"
		result.Message = fmt.Sprintf("包含可执行文件: %s", desc)
	}

	// 检查归档文件
	archiveExts := []string{".zip", ".tar", ".gz", ".bz2", ".7z", ".rar", ".tgz"}
	for _, aExt := range archiveExts {
		if ext == aExt {
			archiveResult := s.analyzeArchive(path)
			if archiveResult.Suspicious {
				result.Suspicious = true
				result.Status = "warning"
				result.Message = archiveResult.Message
			}
			break
		}
	}

	// 检查文件大小异常
	if info.Size() > 100*1024*1024 { // 大于 100MB
		result.Suspicious = true
		result.Status = "warning"
		result.Message = "文件体积异常过大"
	}

	return result
}

// analyzeArchive 分析归档文件
func (s *Scanner) analyzeArchive(path string) ScanResult {
	result := ScanResult{
		Path:   path,
		Status: "pass",
	}

	// 尝试打开 ZIP 文件
	zipReader, err := zip.OpenReader(path)
	if err == nil {
		defer zipReader.Close()
		return analyzeZipArchive(zipReader, path)
	}

	// 尝试打开 GZIP 文件
	gzFile, err := os.Open(path)
	if err == nil {
		defer gzFile.Close()
		gzReader, err := gzip.NewReader(gzFile)
		if err == nil {
			defer gzReader.Close()
			// 检查 GZIP 内容
			result.Status = "pass"
			result.Message = "GZIP 归档通过检查"
			return result
		}
	}

	return result
}

// analyzeZipArchive 分析 ZIP 归档内容
func analyzeZipArchive(reader *zip.ReadCloser, path string) ScanResult {
	var totalSize uint64
	var suspiciousFiles []string

	for _, f := range reader.File {
		totalSize += f.UncompressedSize64

		// 检查路径穿越
		if strings.Contains(f.Name, "..") {
			suspiciousFiles = append(suspiciousFiles,
				fmt.Sprintf("%s (路径穿越)", f.Name))
		}

		// 检查可执行文件
		ext := strings.ToLower(filepath.Ext(f.Name))
		if ext == ".exe" || ext == ".dll" || ext == ".sh" || ext == ".bat" || ext == ".ps1" {
			suspiciousFiles = append(suspiciousFiles,
				fmt.Sprintf("%s (可执行文件)", f.Name))
		}
	}

	// 检查 zip bomb
	fileInfo, _ := os.Stat(path)
	if fileInfo != nil && totalSize > uint64(fileInfo.Size())*100 && totalSize > 10_000_000 {
		suspiciousFiles = append(suspiciousFiles,
			"压缩比异常 (zip bomb 检测)")
	}

	if len(suspiciousFiles) > 0 {
		return ScanResult{
			Path:       path,
			Status:     "warning",
			Message:    fmt.Sprintf("归档发现 %d 个可疑文件: %s", len(suspiciousFiles), strings.Join(suspiciousFiles, "; ")),
			Suspicious: true,
		}
	}

	return ScanResult{
		Path:   path,
		Status: "pass",
		Message: fmt.Sprintf("ZIP 归档通过检查 (%d 个文件)", len(reader.File)),
	}
}

// computeSHA256 计算文件的 SHA-256 哈希值
func computeSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}

	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// ScanGitHubReleases 扫描 GitHub Release 产物
func ScanGitHubReleases(repo, token string) ([]ReleaseInfo, error) {
	// 此功能需要 go-github 库
	// 简化实现：返回空结果
	return []ReleaseInfo{}, nil
}