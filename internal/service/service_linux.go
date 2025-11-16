//go:build linux

package service

import (
	"fmt"
	"os"
	"os/exec"
)

// Linux 下安装服务（systemd 或 SysV）
func Install(opts InstallOptions) error {
	if opts.Name == "" {
		opts.Name = "ipgw-go"
	}
	if opts.Description == "" {
		opts.Description = "IPGW Go 网关管理服务"
	}
	if opts.Kind == "" {
		opts.Kind = KindSystemd
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("安装服务需要 root 权限")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	switch opts.Kind {
	case KindSystemd:
		return installSystemd(opts, exe)
	case KindSysV:
		return installSysV(opts, exe)
	default:
		return fmt.Errorf("不支持的服务类型: %s", opts.Kind)
	}
}

// Linux 下卸载服务
func Uninstall(opts InstallOptions) error {
	if opts.Name == "" {
		opts.Name = "ipgw-go"
	}
	if opts.Kind == "" {
		opts.Kind = KindSystemd
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("卸载服务需要 root 权限")
	}
	switch opts.Kind {
	case KindSystemd:
		_ = exec.Command("systemctl", "disable", "--now", opts.Name).Run()
		return os.Remove("/etc/systemd/system/" + opts.Name + ".service")
	case KindSysV:
		_ = exec.Command("update-rc.d", "-f", opts.Name, "remove").Run()
		return os.Remove("/etc/init.d/" + opts.Name)
	default:
		return fmt.Errorf("不支持的服务类型: %s", opts.Kind)
	}
}

func installSystemd(opts InstallOptions, exe string) error {
	unitPath := "/etc/systemd/system/" + opts.Name + ".service"
	content := fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target

[Service]
Type=simple
ExecStart=%s daemon
Restart=always

[Install]
WantedBy=multi-user.target
`, opts.Description, exe)
	if err := os.WriteFile(unitPath, []byte(content), 0644); err != nil {
		return err
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	_ = exec.Command("systemctl", "enable", opts.Name).Run()
	return nil
}

func installSysV(opts InstallOptions, exe string) error {
	scriptPath := "/etc/init.d/" + opts.Name
	script := fmt.Sprintf(`#!/bin/sh
### BEGIN INIT INFO
# Provides:          %s
# Required-Start:    $network
# Required-Stop:     $network
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: %s
### END INIT INFO

case "$1" in
  start)
    nohup %s daemon >/var/log/%s.log 2>&1 &
    ;;
  stop)
    pkill -f '%s daemon'
    ;;
  restart)
    $0 stop
    $0 start
    ;;
  *)
    echo "Usage: $0 {start|stop|restart}"
    exit 1
esac

exit 0
`, opts.Name, opts.Description, exe, opts.Name, exe)
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		return err
	}
	_ = exec.Command("update-rc.d", opts.Name, "defaults").Run()
	return nil
}
