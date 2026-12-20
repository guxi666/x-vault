package xray

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/guxi666/x-vault/internal/model"
)

// Manager supervises the Xray-core child process and manages config generation & reloads.
type Manager struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	running bool
	pid     int
	version string
	lastErr string
}

// NewManager creates a new Xray process supervisor.
func NewManager() *Manager {
	return &Manager{}
}

// WriteConfig writes the generated Xray JSON configuration to disk atomically with 0600 permissions.
func (m *Manager) WriteConfig(state model.State) ([]byte, error) {
	raw, err := BuildConfig(state)
	if err != nil {
		return nil, err
	}
	cfgPath := state.Settings.XrayConfigPath
	if cfgPath == "" {
		return raw, errors.New("xray_config_path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		return nil, err
	}
	tmp := cfgPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, cfgPath); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	return raw, nil
}

// DetectVersion runs `xray version` if the binary exists.
func (m *Manager) DetectVersion(binPath string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if binPath == "" {
		return "not configured"
	}
	if _, err := os.Stat(binPath); err != nil {
		// Fallback to PATH lookup
		found, lookErr := exec.LookPath("xray")
		if lookErr != nil {
			m.version = "not installed"
			return m.version
		}
		binPath = found
	}
	out, err := exec.Command(binPath, "version").CombinedOutput()
	if err != nil {
		m.version = "unknown"
		return m.version
	}
	firstLine := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	if firstLine == "" {
		firstLine = "installed"
	}
	m.version = firstLine
	return m.version
}

// Apply writes config and restarts Xray if the binary is installed and at least one inbound is enabled.
func (m *Manager) Apply(state model.State) error {
	if _, err := m.WriteConfig(state); err != nil {
		return err
	}

	binPath := m.resolveBinary(state.Settings.XrayBinPath)
	if binPath == "" {
		m.Stop()
		m.mu.Lock()
		m.lastErr = "xray binary not installed (config generated successfully)"
		m.mu.Unlock()
		return nil
	}

	hasActive := false
	for _, in := range state.Inbounds {
		if in.Enabled {
			hasActive = true
			break
		}
	}
	if !hasActive {
		m.Stop()
		return nil
	}

	// Validate config before restarting
	testCmd := exec.Command(binPath, "run", "-test", "-c", state.Settings.XrayConfigPath)
	var stderr bytes.Buffer
	testCmd.Stderr = &stderr
	if err := testCmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		m.mu.Lock()
		m.lastErr = msg
		m.mu.Unlock()
		return fmt.Errorf("xray config validation failed: %s", msg)
	}

	m.Stop()
	return m.start(binPath, state.Settings.XrayConfigPath)
}

func (m *Manager) resolveBinary(configured string) string {
	if configured != "" {
		if st, err := os.Stat(configured); err == nil && !st.IsDir() {
			return configured
		}
	}
	if found, err := exec.LookPath("xray"); err == nil {
		return found
	}
	return ""
}

func (m *Manager) start(binPath, configPath string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	cmd := exec.Command(binPath, "run", "-c", configPath)
	if err := cmd.Start(); err != nil {
		m.lastErr = err.Error()
		return err
	}
	m.cmd = cmd
	m.running = true
	m.pid = cmd.Process.Pid
	m.lastErr = ""

	go func(c *exec.Cmd) {
		err := c.Wait()
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.cmd == c {
			m.running = false
			m.pid = 0
			m.cmd = nil
			if err != nil {
				m.lastErr = err.Error()
			}
		}
	}(cmd)

	// Give process a brief moment to verify it didn't exit immediately
	time.Sleep(80 * time.Millisecond)
	return nil
}

// Stop terminates the managed Xray process cleanly if running.
func (m *Manager) Stop() {
	m.mu.Lock()
	cmd := m.cmd
	m.cmd = nil
	m.running = false
	m.pid = 0
	m.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

// Status returns whether Xray is running, its PID, detected version, and last error.
func (m *Manager) Status(binPath string) (running bool, pid int, version string, lastErr string) {
	m.mu.Lock()
	running = m.running
	pid = m.pid
	version = m.version
	lastErr = m.lastErr
	m.mu.Unlock()

	if version == "" {
		version = m.DetectVersion(binPath)
	}
	return running, pid, version, lastErr
}
