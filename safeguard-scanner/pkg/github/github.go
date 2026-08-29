// Package github 提供 GitHub API 集成功能
package github

import (
	"context"
	"fmt"
	"os"

	"github.com/google/go-github/v62/github"
	"golang.org/x/oauth2"
)

// Client GitHub API 客户端
type Client struct {
	client *github.Client
	owner  string
	repo   string
}

// AssetInfo Release 资产信息
type AssetInfo struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	DownloadURL string `json:"download_url"`
	ContentType string `json:"content_type"`
	Downloads   int    `json:"downloads"`
}

// ReleaseInfo Release 信息
type ReleaseInfo struct {
	ID          int64       `json:"id"`
	Tag         string      `json:"tag"`
	Name        string      `json:"name"`
	IsPreRelease bool       `json:"is_prerelease"`
	Assets      []AssetInfo `json:"assets"`
}

// NewClient 创建新的 GitHub 客户端
func NewClient(token string) *Client {
	ts := oauth2.StaticTokenSource(
		&oauth2.Token{AccessToken: token},
	)
	tc := oauth2.NewClient(context.Background(), ts)
	client := github.NewClient(tc)

	return &Client{
		client: client,
	}
}

// NewClientFromEnv 从环境变量创建 GitHub 客户端
func NewClientFromEnv() (*Client, error) {
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		return nil, fmt.Errorf("GITHUB_TOKEN 环境变量未设置")
	}
	return NewClient(token), nil
}

// GetReleases 获取仓库的 Release 列表
func (c *Client) GetReleases(owner, repo string, perPage int) ([]ReleaseInfo, error) {
	if perPage <= 0 {
		perPage = 30
	}

	opt := &github.ListOptions{PerPage: perPage}
	releases, _, err := c.client.Repositories.ListReleases(
		context.Background(), owner, repo, opt,
	)
	if err != nil {
		return nil, fmt.Errorf("获取 Release 列表失败: %w", err)
	}

	var result []ReleaseInfo
	for _, r := range releases {
		release := ReleaseInfo{
			ID:           r.GetID(),
			Tag:          r.GetTagName(),
			Name:         r.GetName(),
			IsPreRelease: r.GetPrerelease(),
			Assets:       make([]AssetInfo, 0),
		}

		for _, a := range r.Assets {
			release.Assets = append(release.Assets, AssetInfo{
				ID:          a.GetID(),
				Name:        a.GetName(),
				Size:        a.GetSize(),
				DownloadURL: a.GetBrowserDownloadURL(),
				ContentType: a.GetContentType(),
				Downloads:   a.GetDownloadCount(),
			})
		}

		result = append(result, release)
	}

	return result, nil
}

// GetRepoInfo 获取仓库信息
func (c *Client) GetRepoInfo(owner, repo string) (*github.Repository, error) {
	repository, _, err := c.client.Repositories.Get(
		context.Background(), owner, repo,
	)
	if err != nil {
		return nil, fmt.Errorf("获取仓库信息失败: %w", err)
	}
	return repository, nil
}

// GetFileContent 获取仓库文件内容
func (c *Client) GetFileContent(owner, repo, filePath string) ([]byte, error) {
	content, _, _, err := c.client.Repositories.GetContents(
		context.Background(), owner, repo, filePath,
		&github.RepositoryContentGetOptions{},
	)
	if err != nil {
		return nil, fmt.Errorf("获取文件内容失败: %w", err)
	}

	if content == nil {
		return nil, fmt.Errorf("文件为空")
	}

	decoded, err := content.GetContent()
	if err != nil {
		return nil, fmt.Errorf("解码文件内容失败: %w", err)
	}

	return []byte(decoded), nil
}

// ListReleases 列出仓库所有 Release（高级接口）
func (c *Client) ListReleases(owner, repo string) ([]ReleaseInfo, error) {
	return c.GetReleases(owner, repo, 100)
}