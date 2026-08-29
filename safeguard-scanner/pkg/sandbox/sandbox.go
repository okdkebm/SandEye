// Package sandbox 提供沙箱/虚拟化环境检测功能
// 对标 360 的沙箱检测和反虚拟化能力
package sandbox

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

// SandboxResult 沙箱检测结果
type SandboxResult struct {
	IsSandbox        bool     `json:"is_sandbox"`
	IsVM             bool     `json:"is_vm"`
	IsContainer      bool     `json:"is_container"`
	IsDebugger       bool     `json:"is_debugger"`
	SandboxName      string   `json:"sandbox_name,omitempty"`
	VMName           string   `json:"vm_name,omitempty"`
	Confidence       float64  `json:"confidence"` // 0.0 - 1.0
	DetectedIndicators []string `json:"detected_indicators"`
	Score            int      `json:"score"` // 0-100
}

// DetectAll 执行全面的沙箱/虚拟化环境检测
func DetectAll() SandboxResult {
	result := SandboxResult{}
	indicators := []string{}

	// 1. 检测调试器
	if detectDebugger() {
		result.IsDebugger = true
		indicators = append(indicators, "检测到调试器")
	}

	// 2. 检测沙箱环境
	sandboxName, isSandbox := detectSandbox()
	if isSandbox {
		result.IsSandbox = true
		result.SandboxName = sandboxName
		indicators = append(indicators, fmt.Sprintf("检测到沙箱环境: %s", sandboxName))
	}

	// 3. 检测虚拟机
	vmName, isVM := detectVM()
	if isVM {
		result.IsVM = true
		result.VMName = vmName
		indicators = append(indicators, fmt.Sprintf("检测到虚拟机: %s", vmName))
	}

	// 4. 检测容器环境
	if detectContainer() {
		result.IsContainer = true
		indicators = append(indicators, "检测到容器环境")
	}

	// 5. 检测其他沙箱特征
	extraIndicators := detectExtraSandboxIndicators()
	indicators = append(indicators, extraIndicators...)

	result.DetectedIndicators = indicators

	// 计算置信度
	confidence := 0.0
	if result.IsDebugger {
		confidence += 0.3
	}
	if result.IsSandbox {
		confidence += 0.4
	}
	if result.IsVM {
		confidence += 0.2
	}
	if result.IsContainer {
		confidence += 0.1
	}
	// 额外指标
	confidence += float64(len(extraIndicators)) * 0.1
	if confidence > 1.0 {
		confidence = 1.0
	}
	result.Confidence = confidence

	// 计算评分
	score := 0
	if result.IsDebugger {
		score += 30
	}
	if result.IsSandbox {
		score += 40
	}
	if result.IsVM {
		score += 20
	}
	if result.IsContainer {
		score += 10
	}
	score += len(extraIndicators) * 10
	if score > 100 {
		score = 100
	}
	result.Score = score

	return result
}

// 检测调试器
func detectDebugger() bool {
	// 在 Go 中无法直接使用 Windows API 检查调试器
	// 这里通过检查环境变量和进程特征来推断

	// 检查常见调试器环境变量
	debuggerVars := []string{
		"DEBUG", "DEBUGGER", "TRACE", "TRACING",
		"DYLD_INSERT_LIBRARIES", "LD_PRELOAD",
		"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
	}

	for _, v := range debuggerVars {
		if val := os.Getenv(v); val != "" {
			return true
		}
	}

	// 检查是否是 IDE 启动
	ideVars := []string{
		"VSCODE_", "GITPOD_", "CODESPACES",
		"TERM_PROGRAM", "GOROOT",
	}

	for _, v := range ideVars {
		for _, env := range os.Environ() {
			if strings.HasPrefix(env, v) {
				return true
			}
		}
	}

	return false
}

// 检测沙箱环境
func detectSandbox() (string, bool) {
	hostname, _ := os.Hostname()
	hostnameLower := strings.ToLower(hostname)
	username := strings.ToLower(os.Getenv("USER") + os.Getenv("USERNAME"))

	// 沙箱特征主机名
	sandboxHostnames := []string{
		"sandbox", "sandboxie", "cuckoo", "cuckoo2", "cuckoo3",
		"malware", "analysis", "virustotal", "virustotal-analysis",
		"hybrid-analysis", "joesandbox", "anyrun", "any.run",
		"detection", "sample", "malware-analysis",
		"win7", "win10", "windows7", "windows10",
		"local", "administrator", "admin-pc", "test-pc",
		"vmware", "vbox", "virtual", "kali", "remnux",
		"flare", "commando", "windows-sandbox",
		"intel", "amd", "test", "demo", "evaluation",
	}

	for _, name := range sandboxHostnames {
		if strings.Contains(hostnameLower, name) {
			return name, true
		}
	}

	// 沙箱特征用户名
	sandboxUsernames := []string{
		"sandbox", "malware", "analysis", "virus", "cuckoo",
		"admin", "administrator", "test", "user", "demo",
		"vmware", "vboxuser", "vagrant", "jenkins", "ci",
		"currentuser", "owner", "sample",
	}

	for _, name := range sandboxUsernames {
		if strings.Contains(username, name) {
			return name, true
		}
	}

	// 检查 CPU 核心数 (沙箱通常只有 1-2 核心)
	cpuCount := runtime.NumCPU()
	if cpuCount <= 1 {
		return "low_cpu_cores", true
	}

	// 检查内存大小 (通过环境变量推断)
	// 沙箱通常分配较少内存

	return "", false
}

// 检测虚拟机
func detectVM() (string, bool) {
	// 通过检查系统文件判断虚拟机
	vmFiles := map[string]string{
		// VMware
		"/usr/lib/vmware-tools":           "VMware",
		"/usr/sbin/vmware-checkvm":        "VMware",
		"/proc/version":                    "VMware (via kernel)",
		// VirtualBox
		"/usr/sbin/VBoxControl":           "VirtualBox",
		"/usr/sbin/VBoxService":           "VirtualBox",
		"/usr/sbin/VBoxGuestAdditions":    "VirtualBox",
		// QEMU
		"/sys/devices/virtual/dmi/id/product_name": "QEMU",
		// Xen
		"/proc/xen":                       "Xen",
		"/sys/hypervisor":                 "Xen",
		// KVM
		"/sys/devices/virtual/misc/kvm":   "KVM",
		// Hyper-V
		"/usr/bin/hv_kvp_daemon":          "Hyper-V",
	}

	for filePath, vmName := range vmFiles {
		if _, err := os.Stat(filePath); err == nil {
			// 对于 /proc/version 需要进一步检查
			if filePath == "/proc/version" {
				data, _ := os.ReadFile(filePath)
				content := string(data)
				if strings.Contains(strings.ToLower(content), "vmware") {
					return vmName, true
				}
				continue
			}
			return vmName, true
		}
	}

	// Windows 环境下的 VM 检测
	if runtime.GOOS == "windows" {
		// 检查常见 VM 驱动
		vmDrivers := []string{
			"vmmouse.sys",  // VMware
			"vboxguest.sys", // VirtualBox
			"vboxsf.sys",   // VirtualBox
			"xen.sys",      // Xen
			"xennet.sys",   // Xen
			"hgfs.sys",     // VMware
		}

		systemRoot := os.Getenv("SystemRoot")
		if systemRoot != "" {
			driverDir := systemRoot + "\\System32\\drivers\\"
			for _, driver := range vmDrivers {
				if _, err := os.Stat(driverDir + driver); err == nil {
					vmName := strings.Split(driver, ".")[0]
					return vmName, true
				}
			}
		}
	}

	return "", false
}

// 检测容器环境
func detectContainer() bool {
	// 检查 Docker 环境
	dockerFiles := []string{
		"/.dockerenv",
		"/run/.containerenv",
		"/proc/1/cgroup",
	}

	for _, f := range dockerFiles {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		content := string(data)
		if strings.Contains(content, "docker") ||
			strings.Contains(content, "containerd") ||
			strings.Contains(content, "kubepods") ||
			strings.Contains(content, "lxc") {
			return true
		}
	}

	return false
}

// 检测额外的沙箱特征
func detectExtraSandboxIndicators() []string {
	indicators := []string{}

	// 检查常见分析工具
	analysisTools := []string{
		"procmon", "procmon64", "processmonitor",
		"regmon", "regmon64",
		"filemon", "filemon64",
		"wireshark", "tshark", "dumpcap",
		"fiddler", "charles", "burpsuite",
		"ollydbg", "x64dbg", "x32dbg",
		"windbg", "ida", "ghidra",
		"apimonitor", "apilogger", "spy++",
		"tcpview", "tcpview64",
		"autoruns", "autorunsc",
		"processhacker", "process-explorer",
		"pestudio", "peid", "die", "detect-it-easy",
		"sysinternals", "procexp", "handle",
		"vmmap", "rammap", "strings",
		"fakenet", "inetsim", "apateDNS",
		"cuckoo", "cape", "viper", "misp",
		"yara", "yarascanner", "yarax",
		"clamav", "clamscan", "freshclam",
		"inotify", "fanotify", "auditd",
	}

	path := os.Getenv("PATH")
	pathLower := strings.ToLower(path)

	for _, tool := range analysisTools {
		if strings.Contains(pathLower, tool) {
			indicators = append(indicators,
				fmt.Sprintf("检测到分析工具: %s", tool))
		}
	}

	// 检查沙箱环境变量
	sandboxEnvVars := []string{
		"CUCKOO", "CUCKOO_ROOT", "CUCKOO_CWD",
		"VIRUSTOTAL", "VT_API_KEY",
		"JOE_SANDBOX", "ANY_RUN",
		"HYBRID_ANALYSIS", "HA_API_KEY",
		"CAPE", "MISP",
		"CRYPTO_ANALYSIS", "MALWARE_ANALYSIS",
	}

	for _, v := range sandboxEnvVars {
		if val := os.Getenv(v); val != "" {
			indicators = append(indicators,
				fmt.Sprintf("检测到沙箱环境变量: %s", v))
		}
	}

	// 检查屏幕分辨率 (沙箱通常分辨率较低)
	// 仅通过环境变量检查
	display := os.Getenv("DISPLAY")
	if display == ":0" || display == ":0.0" || display == "localhost:0" {
		// 常见沙箱显示设置
	}

	return indicators
}

// IsSandboxed 快速检测是否在沙箱中
func IsSandboxed() bool {
	result := DetectAll()
	return result.IsSandbox || result.IsVM || result.IsContainer || result.IsDebugger
}

// GetEnvironmentSummary 获取环境摘要
func GetEnvironmentSummary() map[string]string {
	summary := make(map[string]string)

	summary["os"] = runtime.GOOS
	summary["arch"] = runtime.GOARCH
	summary["hostname"], _ = os.Hostname()
	summary["cpu_cores"] = fmt.Sprintf("%d", runtime.NumCPU())
	summary["go_version"] = runtime.Version()

	// 检测结果
	result := DetectAll()
	summary["is_sandbox"] = fmt.Sprintf("%v", result.IsSandbox)
	summary["is_vm"] = fmt.Sprintf("%v", result.IsVM)
	summary["is_debugger"] = fmt.Sprintf("%v", result.IsDebugger)
	summary["sandbox_score"] = fmt.Sprintf("%d", result.Score)

	if result.SandboxName != "" {
		summary["sandbox_name"] = result.SandboxName
	}
	if result.VMName != "" {
		summary["vm_name"] = result.VMName
	}

	return summary
}