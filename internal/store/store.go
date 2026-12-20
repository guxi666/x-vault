package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/guxi666/x-vault/internal/model"
	"github.com/guxi666/x-vault/internal/security"
)

// Store manages atomic, thread-safe persistence of the panel state in a 0600 JSON file.
type Store struct {
	mu       sync.RWMutex
	filePath string
	state    model.State
}

// InitResult reports newly generated bootstrap credentials on first-time initialization.
type InitResult struct {
	Created       bool
	PlainPassword string
	Settings      model.PanelSettings
}

// Open loads an existing state file or initializes a new secure default state.
func Open(filePath string) (*Store, InitResult, error) {
	if err := os.MkdirAll(filepath.Dir(filePath), 0o700); err != nil {
		return nil, InitResult{}, err
	}

	s := &Store{filePath: filePath}
	data, err := os.ReadFile(filePath)
	if err == nil {
		if err := json.Unmarshal(data, &s.state); err != nil {
			return nil, InitResult{}, fmt.Errorf("parse state file: %w", err)
		}
		if s.state.Inbounds == nil {
			s.state.Inbounds = []model.Inbound{}
		}
		return s, InitResult{Created: false, Settings: s.state.Settings}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, InitResult{}, err
	}

	plainPwd, settings, err := newDefaultSettings(filepath.Dir(filePath))
	if err != nil {
		return nil, InitResult{}, err
	}
	s.state = model.State{
		Version:  1,
		Settings: settings,
		Inbounds: []model.Inbound{},
	}
	if err := s.saveLocked(); err != nil {
		return nil, InitResult{}, err
	}
	return s, InitResult{Created: true, PlainPassword: plainPwd, Settings: settings}, nil
}

func newDefaultSettings(dataDir string) (string, model.PanelSettings, error) {
	port, err := security.RandomPort(20000, 58000)
	if err != nil {
		return "", model.PanelSettings{}, err
	}
	pathRand, err := security.RandomHex(6)
	if err != nil {
		return "", model.PanelSettings{}, err
	}
	plainPwd, err := security.RandomPassword(16)
	if err != nil {
		return "", model.PanelSettings{}, err
	}
	pwdHash, err := security.HashPassword(plainPwd)
	if err != nil {
		return "", model.PanelSettings{}, err
	}
	sessSecret, err := security.RandomHex(32)
	if err != nil {
		return "", model.PanelSettings{}, err
	}
	subToken, err := security.RandomHex(16)
	if err != nil {
		return "", model.PanelSettings{}, err
	}

	settings := model.PanelSettings{
		ListenAddr:     "127.0.0.1", // Secure by default: SSH port forwarding only until changed
		Port:           port,
		BasePath:       "/p/" + pathRand,
		Username:       "admin",
		PasswordHash:   pwdHash,
		SessionSecret:  sessSecret,
		TOTPEnabled:    false,
		SubEnabled:     true,
		SubToken:       subToken,
		TLSMode:        "off",
		PrivacyNoLog:   true,
		XrayBinPath:    "/usr/local/x-vault/bin/xray",
		XrayConfigPath: filepath.Join(dataDir, "xray-config.json"),
		XrayLogLevel:   "warning",
		Theme:          "system",
		UpdatedAt:      time.Now().UTC(),
	}
	return plainPwd, settings, nil
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.filePath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, s.filePath)
}

// GetState returns a deep copy of the current state.
func (s *Store) GetState() model.State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw, _ := json.Marshal(s.state)
	var cp model.State
	_ = json.Unmarshal(raw, &cp)
	if cp.Inbounds == nil {
		cp.Inbounds = []model.Inbound{}
	}
	return cp
}

// GetSettings returns a copy of panel settings.
func (s *Store) GetSettings() model.PanelSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.Settings
}

// UpdateSettings atomically modifies and persists panel settings.
func (s *Store) UpdateSettings(fn func(*model.PanelSettings) error) (model.PanelSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.state.Settings
	if err := fn(&cp); err != nil {
		return model.PanelSettings{}, err
	}
	cp.UpdatedAt = time.Now().UTC()
	s.state.Settings = cp
	if err := s.saveLocked(); err != nil {
		return model.PanelSettings{}, err
	}
	return cp, nil
}

// ListInbounds returns a copy of all inbounds.
func (s *Store) ListInbounds() []model.Inbound {
	return s.GetState().Inbounds
}

// AddInbound validates port uniqueness and persists a new inbound.
func (s *Store) AddInbound(in model.Inbound) (model.Inbound, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.state.Inbounds {
		if existing.Port == in.Port {
			return model.Inbound{}, fmt.Errorf("port %d is already used by inbound %q", in.Port, existing.Remark)
		}
	}
	if in.Port == s.state.Settings.Port {
		return model.Inbound{}, fmt.Errorf("port %d conflicts with panel port", in.Port)
	}
	now := time.Now().UTC()
	if in.ID == "" {
		id, err := security.RandomHex(6)
		if err != nil {
			return model.Inbound{}, err
		}
		in.ID = id
	}
	if in.Tag == "" {
		in.Tag = fmt.Sprintf("in-%s-%d", in.Protocol, in.Port)
	}
	if in.Listen == "" {
		in.Listen = "0.0.0.0"
	}
	if in.Clients == nil {
		in.Clients = []model.Client{}
	}
	in.CreatedAt = now
	in.UpdatedAt = now
	s.state.Inbounds = append(s.state.Inbounds, in)
	if err := s.saveLocked(); err != nil {
		return model.Inbound{}, err
	}
	return in, nil
}

// UpdateInbound replaces an existing inbound by ID.
func (s *Store) UpdateInbound(id string, updated model.Inbound) (model.Inbound, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, existing := range s.state.Inbounds {
		if existing.ID == id {
			idx = i
		} else if existing.Port == updated.Port {
			return model.Inbound{}, fmt.Errorf("port %d is already used by inbound %q", updated.Port, existing.Remark)
		}
	}
	if idx == -1 {
		return model.Inbound{}, errors.New("inbound not found")
	}
	if updated.Port == s.state.Settings.Port {
		return model.Inbound{}, fmt.Errorf("port %d conflicts with panel port", updated.Port)
	}
	updated.ID = id
	updated.CreatedAt = s.state.Inbounds[idx].CreatedAt
	updated.UpdatedAt = time.Now().UTC()
	if updated.Tag == "" {
		updated.Tag = fmt.Sprintf("in-%s-%d", updated.Protocol, updated.Port)
	}
	if updated.Listen == "" {
		updated.Listen = "0.0.0.0"
	}
	if updated.Clients == nil {
		updated.Clients = []model.Client{}
	}
	s.state.Inbounds[idx] = updated
	if err := s.saveLocked(); err != nil {
		return model.Inbound{}, err
	}
	return updated, nil
}

// DeleteInbound removes an inbound by ID.
func (s *Store) DeleteInbound(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, existing := range s.state.Inbounds {
		if existing.ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return errors.New("inbound not found")
	}
	s.state.Inbounds = append(s.state.Inbounds[:idx], s.state.Inbounds[idx+1:]...)
	return s.saveLocked()
}

// Backup writes a timestamped copy of the state file to backupDir.
func (s *Store) Backup(backupDir string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return "", err
	}
	dest := filepath.Join(backupDir, fmt.Sprintf("x-vault-backup-%s.json", time.Now().UTC().Format("20060102-150405")))
	if err := os.WriteFile(dest, raw, 0o600); err != nil {
		return "", err
	}
	return dest, nil
}
