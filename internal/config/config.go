package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// 保活配置
type KeepAliveConfig struct {
	Enabled         bool   `json:"enabled"`
	IntervalSeconds int    `json:"interval_seconds"`
	Mode            string `json:"mode"`  // relogin 或 cloudflare
	Bytes           int64  `json:"bytes"` // cloudflare 下载字节数
}

// 基础配置，最小只需要用户名和密码
type Config struct {
	Username          string          `json:"username"`
	Password          string          `json:"password"`
	GatewayBaseURL    string          `json:"gateway_base_url,omitempty"`
	BypassSystemProxy bool            `json:"bypass_system_proxy,omitempty"`
	KeepAlive         KeepAliveConfig `json:"keep_alive"`
}

// 默认配置文件路径：与可执行文件同目录下的 config.json
func DefaultConfigPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exe), "config.json"), nil
}

// 从指定路径加载配置；path 为空时使用默认路径
func Load(path string) (*Config, error) {
	if path == "" {
		var err error
		path, err = DefaultConfigPath()
		if err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.Username == "" || cfg.Password == "" {
		return nil, errors.New("username 和 password 必须在配置中提供")
	}
	applyDefaults(&cfg)
	return &cfg, nil
}

// 应用一些合理的默认值
func applyDefaults(cfg *Config) {
	if cfg.KeepAlive.IntervalSeconds <= 0 {
		cfg.KeepAlive.IntervalSeconds = 300 // 默认 5 分钟
	}
	if cfg.KeepAlive.Mode == "" {
		cfg.KeepAlive.Mode = "relogin"
	}
	if cfg.KeepAlive.Bytes <= 0 {
		cfg.KeepAlive.Bytes = 10 * 1024 * 1024 // 默认 10MB
	}
}
