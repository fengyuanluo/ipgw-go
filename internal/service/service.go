package service

// 服务类型抽象
type Kind string

const (
	KindSystemd Kind = "systemd"
	KindSysV    Kind = "sysv"
	KindWindows Kind = "windows"
)

// 服务安装选项
type InstallOptions struct {
	Kind        Kind
	Name        string
	DisplayName string
	Description string
}
