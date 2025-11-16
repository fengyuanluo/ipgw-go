//go:build windows

package service

import (
	"fmt"
	"os"
	"os/exec"
)

// Windows 下安装服务，使用系统服务管理器
func Install(opts InstallOptions) error {
	if opts.Name == "" {
		opts.Name = "ipgw-go"
	}
	if opts.DisplayName == "" {
		opts.DisplayName = "IPGW Go Service"
	}
	if opts.Description == "" {
		opts.Description = "IPGW Go 网关管理服务"
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	binPath := fmt.Sprintf("\"%s\" daemon", exe)
	cmd := exec.Command("sc", "create", opts.Name, "binPath=", binPath, "start=", "auto", "DisplayName=", opts.DisplayName)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("sc create 失败: %v, 输出: %s", err, string(out))
	}
	_ = exec.Command("sc", "start", opts.Name).Run()
	return nil
}

// Windows 下卸载服务
func Uninstall(opts InstallOptions) error {
	if opts.Name == "" {
		opts.Name = "ipgw-go"
	}
	_ = exec.Command("sc", "stop", opts.Name).Run()
	cmd := exec.Command("sc", "delete", opts.Name)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("sc delete 失败: %v, 输出: %s", err, string(out))
	}
	return nil
}
