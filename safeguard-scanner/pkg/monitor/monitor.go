// Package monitor 提供文件系统实时监控功能
// 对标 360 的实时防护和下载保护功能
package monitor

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// EventType 监控事件类型
type EventType int

const (
	EventCreated EventType = iota
	EventModified
	EventDeleted
	EventRenamed
	EventPermissionChanged
	EventExecuted
	EventDownloaded
)

func (e EventType) String() string {
	switch e {
	case EventCreated:
		return "created"
	case EventModified:
		return "modified"
	case EventDeleted:
		return "deleted"
	case EventRenamed:
		return "renamed"
	case EventPermissionChanged:
		return "permission_changed"
	case EventExecuted:
		return "executed"
	case EventDownloaded:
		return "downloaded"
	default:
		return "unknown"
	}
}

// FileEvent 文件系统事件
type FileEvent struct {
	Type      EventType `json:"type"`
	Path      string    `json:"path"`
	OldPath   string    `json:"old_path,omitempty"`
	Size      int64     `json:"size"`
	IsDir     bool      `json:"is_dir"`
	Timestamp time.Time `json:"timestamp"`
	Hash      string    `json:"hash,omitempty"`
}

// EventHandler 事件处理函数
type EventHandler func(FileEvent)

// Monitor 文件系统监控器
type Monitor struct {
	watchedDirs  []string
	excludeDirs  []string
	fileStates   map[string]FileState
	handlers     []EventHandler
	ctx          context.Context
	cancel       context.CancelFunc
	mu           sync.RWMutex
	pollInterval time.Duration
	running      bool
}

// FileState 文件状态快照
type FileState struct {
	Size    int64
	Mode    os.FileMode
	ModTime time.Time
	Hash    string
}

// WatchConfig 监控配置
type WatchConfig struct {
	Directories   []string
	ExcludeDirs   []string
	PollInterval  time.Duration
	WatchExecOnly bool
	FileSizeLimit int64
	ExtFilters    []string // 空=监控所有, 如 [".exe", ".dll", ".zip"]
}

// NewMonitor 创建新的文件监控器
func NewMonitor(config WatchConfig) *Monitor {
	ctx, cancel := context.WithCancel(context.Background())

	if config.PollInterval <= 0 {
		config.PollInterval = 5 * time.Second
	}

	return &Monitor{
		watchedDirs:  config.Directories,
		excludeDirs:  config.ExcludeDirs,
		fileStates:   make(map[string]FileState),
		handlers:     make([]EventHandler, 0),
		ctx:          ctx,
		cancel:       cancel,
		pollInterval: config.PollInterval,
	}
}

// AddHandler 添加事件处理器
func (m *Monitor) AddHandler(handler EventHandler) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.handlers = append(m.handlers, handler)
}

// AddWatchDir 添加监控目录
func (m *Monitor) AddWatchDir(dir string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.watchedDirs = append(m.watchedDirs, dir)
}

// Start 启动监控
func (m *Monitor) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.running {
		return fmt.Errorf("monitor already running")
	}

	// 初始化文件状态快照
	for _, dir := range m.watchedDirs {
		if _, err := os.Stat(dir); err != nil {
			log.Printf("警告: 监控目录 %s 不存在", dir)
			continue
		}
		m.snapshotDirectory(dir)
	}

	m.running = true
	log.Printf("文件监控已启动，间隔: %v", m.pollInterval)

	go m.pollLoop()
	return nil
}

// Stop 停止监控
func (m *Monitor) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.running {
		return
	}

	m.cancel()
	m.running = false
	log.Println("文件监控已停止")
}

// 轮询循环
func (m *Monitor) pollLoop() {
	ticker := time.NewTicker(m.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			m.checkChanges()
		}
	}
}

// 检查文件变更
func (m *Monitor) checkChanges() {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, dir := range m.watchedDirs {
		m.checkDirectory(dir)
	}
}

// 检查目录变更
func (m *Monitor) checkDirectory(dir string) {
	currentStates := make(map[string]FileState)

	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}

		// 检查是否排除
		if info.IsDir() && m.isExcluded(path) {
			return filepath.SkipDir
		}

		if !info.IsDir() {
			state := getFileState(path, info)
			currentStates[path] = state

			oldState, exists := m.fileStates[path]
			if !exists {
				// 新文件
				m.fireEvent(FileEvent{
					Type:      EventCreated,
					Path:      path,
					Size:      info.Size(),
					IsDir:     false,
					Timestamp: time.Now(),
					Hash:      state.Hash,
				})
			} else if oldState.ModTime != state.ModTime ||
				oldState.Size != state.Size {
				// 文件被修改
				m.fireEvent(FileEvent{
					Type:      EventModified,
					Path:      path,
					Size:      info.Size(),
					IsDir:     false,
					Timestamp: time.Now(),
					Hash:      state.Hash,
				})
			}
		}

		return nil
	})

	if err != nil {
		log.Printf("监控目录 %s 时出错: %v", dir, err)
	}

	// 检测已删除的文件
	for path := range m.fileStates {
		if _, exists := currentStates[path]; !exists {
			if strings.HasPrefix(path, dir) {
				m.fireEvent(FileEvent{
					Type:      EventDeleted,
					Path:      path,
					Timestamp: time.Now(),
				})
			}
		}
	}

	// 更新状态快照
	m.fileStates = currentStates
}

// 创建目录快照
func (m *Monitor) snapshotDirectory(dir string) {
	filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() && m.isExcluded(path) {
			return filepath.SkipDir
		}
		if !info.IsDir() {
			m.fileStates[path] = getFileState(path, info)
		}
		return nil
	})
}

// 触发事件
func (m *Monitor) fireEvent(event FileEvent) {
	for _, handler := range m.handlers {
		handler(event)
	}
}

// 检查是否排除
func (m *Monitor) isExcluded(path string) bool {
	base := filepath.Base(path)
	for _, excl := range m.excludeDirs {
		if base == excl || strings.Contains(path, excl) {
			return true
		}
	}
	return false
}

// 获取文件状态
func getFileState(path string, info os.FileInfo) FileState {
	hash := ""
	if !info.IsDir() && info.Size() < 100*1024*1024 { // 仅对小于 100MB 的文件计算哈希
		hash = computeQuickHash(path)
	}

	return FileState{
		Size:    info.Size(),
		Mode:    info.Mode(),
		ModTime: info.ModTime(),
		Hash:    hash,
	}
}

// 快速计算文件哈希 (前 64KB 和 后 64KB)
func computeQuickHash(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()

	// 读取前 64KB
	header := make([]byte, 65536)
	n, _ := file.Read(header)
	header = header[:n]

	// 读取后 64KB
	fileInfo, _ := file.Stat()
	var footer []byte
	if fileInfo.Size() > 65536*2 {
		file.Seek(-65536, 2)
		footer = make([]byte, 65536)
		m, _ := file.Read(footer)
		footer = footer[:m]
	}

	// 组合哈希
	combined := append(header, footer...)
	hash := sha256Hash(combined)
	return hash[:16] // 返回前 16 字符作为快速标识
}

// SHA-256 哈希
func sha256Hash(data []byte) string {
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h)
}

// DefaultDownloadMonitor 创建默认的下载监控器
// 监控常用下载目录
func DefaultDownloadMonitor() *Monitor {
	home, _ := os.UserHomeDir()
	downloadDirs := []string{
		filepath.Join(home, "Downloads"),
		filepath.Join(home, "Desktop"),
	}

	config := WatchConfig{
		Directories:  downloadDirs,
		ExcludeDirs:  []string{".git", "__pycache__", "node_modules"},
		PollInterval: 3 * time.Second,
	}

	return NewMonitor(config)
}

// DefaultTempMonitor 创建默认的临时文件监控器
func DefaultTempMonitor() *Monitor {
	return NewMonitor(WatchConfig{
		Directories:  []string{os.TempDir()},
		ExcludeDirs:  []string{},
		PollInterval: 2 * time.Second,
	})
}