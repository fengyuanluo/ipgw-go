package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"ipgw-go/internal/config"
	"ipgw-go/internal/ipgw"
	"ipgw-go/internal/service"
)

// 入口程序：支持一次性登录/登出/查询，以及守护进程模式和服务安装
func main() {
	log.SetFlags(0)

	var (
		action           string
		cfgPath          string
		username         string
		password         string
		bypassProxy      bool
		keepAliveModeStr string
		keepAliveIntv    time.Duration
		keepAliveBytes   int64
		verbose          bool
		serviceKindStr   string
		logoutAll        bool
	)

	// 先从第一个位置参数获取动作
	args := os.Args
	if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
		action = args[1]
		os.Args = append([]string{args[0]}, args[2:]...)
	}

	flag.StringVar(&cfgPath, "config", "", "配置文件路径（默认为可执行文件所在目录的 config.json）")
	flag.StringVar(&username, "username", "", "登录用户名（学工号）")
	flag.StringVar(&password, "password", "", "登录密码")
	flag.BoolVar(&bypassProxy, "bypass-system-proxy", false, "跳过系统代理")
	flag.BoolVar(&logoutAll, "all", false, "下线所有设备")
	flag.StringVar(&keepAliveModeStr, "keepalive-mode", "relogin", "保活方式：relogin 或 cloudflare")
	flag.DurationVar(&keepAliveIntv, "keepalive-interval", 5*time.Minute, "保活间隔，示例：300s、5m、1h")
	flag.Int64Var(&keepAliveBytes, "keepalive-bytes", 10*1024*1024, "Cloudflare 保活下载字节数")
	flag.BoolVar(&verbose, "verbose", false, "输出详细日志")
	flag.StringVar(&serviceKindStr, "service-kind", "", "服务类型：systemd、sysv 或 windows")
	flag.Parse()

	if action == "" {
		if flag.NArg() > 0 {
			action = flag.Arg(0)
		} else {
			action = "daemon"
		}
	}
	// 兼容 Python 版本的短命令别名
	switch action {
	case "i":
		action = "login"
	case "o":
		action = "logout"
	case "s":
		action = "status"
	}

	if verbose {
		log.SetFlags(log.LstdFlags | log.Lshortfile)
	}

	ctx := context.Background()

	switch action {
	case "login":
		cfg, err := resolveConfig(cfgPath, username, password, bypassProxy, keepAliveModeStr, keepAliveIntv, keepAliveBytes)
		if err != nil {
			log.Fatalf("加载配置失败: %v", err)
		}
		if err := doLogin(ctx, cfg); err != nil {
			log.Fatalf("登录失败: %v", err)
		}
	case "logout":
		cfg, err := resolveConfig(cfgPath, username, password, bypassProxy, keepAliveModeStr, keepAliveIntv, keepAliveBytes)
		if err != nil {
			log.Fatalf("加载配置失败: %v", err)
		}
		if err := doLogout(ctx, cfg, logoutAll); err != nil {
			log.Fatalf("登出失败: %v", err)
		}
	case "status":
		cfg, err := resolveConfig(cfgPath, username, password, bypassProxy, keepAliveModeStr, keepAliveIntv, keepAliveBytes)
		if err != nil {
			log.Fatalf("加载配置失败: %v", err)
		}
		if err := doStatus(ctx, cfg); err != nil {
			log.Fatalf("查询状态失败: %v", err)
		}
	case "daemon":
		cfg, err := resolveConfig(cfgPath, username, password, bypassProxy, keepAliveModeStr, keepAliveIntv, keepAliveBytes)
		if err != nil {
			log.Fatalf("加载配置失败: %v", err)
		}
		if err := runDaemon(ctx, cfg); err != nil {
			log.Fatalf("守护进程退出: %v", err)
		}
	case "install-service":
		if err := installService(serviceKindStr); err != nil {
			log.Fatalf("安装服务失败: %v", err)
		}
	case "uninstall-service":
		if err := uninstallService(serviceKindStr); err != nil {
			log.Fatalf("卸载服务失败: %v", err)
		}
	default:
		log.Fatalf("未知操作: %s (可用: login/logout/status/daemon/install-service/uninstall-service)", action)
	}
}

// 解析配置：命令行优先，其次为配置文件
func resolveConfig(cfgPath, username, password string, bypassProxy bool, keepAliveModeStr string, keepAliveIntv time.Duration, keepAliveBytes int64) (*config.Config, error) {
	if username != "" && password != "" {
		cfg := &config.Config{
			Username:          username,
			Password:          password,
			BypassSystemProxy: bypassProxy,
			KeepAlive: config.KeepAliveConfig{
				Enabled:         true,
				IntervalSeconds: int(keepAliveIntv.Seconds()),
				Mode:            keepAliveModeStr,
				Bytes:           keepAliveBytes,
			},
		}
		return cfg, nil
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	if username != "" {
		cfg.Username = username
	}
	if password != "" {
		cfg.Password = password
	}
	if bypassProxy {
		cfg.BypassSystemProxy = true
	}
	if keepAliveModeStr != "" {
		cfg.KeepAlive.Mode = keepAliveModeStr
	}
	if keepAliveIntv > 0 {
		cfg.KeepAlive.IntervalSeconds = int(keepAliveIntv.Seconds())
	}
	if keepAliveBytes > 0 {
		cfg.KeepAlive.Bytes = keepAliveBytes
	}
	return cfg, nil
}

func buildIPGW(ctx context.Context, cfg *config.Config) (*ipgw.IPGW, error) {
	return ipgw.NewIPGW(ctx, cfg.BypassSystemProxy)
}

func doLogin(ctx context.Context, cfg *config.Config) error {
	client, err := buildIPGW(ctx, cfg)
	if err != nil {
		return err
	}
	// 先查询当前 IPGW 状态，若已经在线则不再重复登录
	status, err := client.GetStatus(ctx, false)
	if err != nil {
		return err
	}
	if status != nil && status.Error == "ok" {
		log.Println("ip已经在线，无需登录")
		return nil
	}
	result, err := client.Login(ctx, cfg.Username, cfg.Password)
	if err != nil {
		return err
	}
	switch result {
	case ipgw.LoginSuccessful:
		log.Println("登录成功")
	case ipgw.UsernameOrPasswordError:
		return fmt.Errorf("用户名或密码错误")
	case ipgw.ArrearageUserError:
		return fmt.Errorf("用户已欠费")
	case ipgw.NoResponseDataError:
		return fmt.Errorf("用户欠费后未重新连接无线网络")
	default:
		return fmt.Errorf("登录失败，未知状态: %v", result)
	}
	status, err = client.GetStatus(ctx, true)
	if err != nil {
		return err
	}
	printStatus(status)
	return nil
}

func doLogout(ctx context.Context, cfg *config.Config, logoutAll bool) error {
	client, err := buildIPGW(ctx, cfg)
	if err != nil {
		return err
	}
	status, err := client.GetStatus(ctx, false)
	if err != nil {
		return err
	}
	switch status.Error {
	case "not_online_error":
		return fmt.Errorf("ip不在线，无法下线")
	case "ok":
		if logoutAll {
			if err := client.BatchLogout(ctx); err != nil {
				return err
			}
			log.Println("成功断开所有连接")
			return nil
		}
		if status.UserName == "" || status.OnlineIP == "" {
			return fmt.Errorf("状态中缺少用户名或 IP，无法登出")
		}
		if err := client.AdvancedLogout(ctx, status.UserName, status.OnlineIP); err != nil {
			return err
		}
		log.Println("成功注销当前账号")
		return nil
	default:
		return fmt.Errorf("未知的 IPGW 状态: %s", status.Error)
	}
}

func doStatus(ctx context.Context, cfg *config.Config) error {
	client, err := buildIPGW(ctx, cfg)
	if err != nil {
		return err
	}
	status, err := client.GetStatus(ctx, false)
	if err != nil {
		return err
	}
	printStatus(status)
	return nil
}

// 守护进程模式：持续运行保活逻辑
func runDaemon(ctx context.Context, cfg *config.Config) error {
	mode := ipgw.ParseKeepAliveMode(cfg.KeepAlive.Mode)
	interval := time.Duration(cfg.KeepAlive.IntervalSeconds) * time.Second
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	opts := ipgw.KeepAliveOptions{
		Mode:     mode,
		Interval: interval,
		Bytes:    cfg.KeepAlive.Bytes,
		Username: cfg.Username,
		Password: cfg.Password,
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	if runtime.GOOS == "windows" {
		signal.Notify(sigCh, os.Interrupt)
	} else {
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	}
	go func() {
		<-sigCh
		cancel()
	}()

	log.Println("启动 IPGW 保活守护进程……")
	retryDelay := 15 * time.Second
	for {
		client, err := buildIPGW(ctx, cfg)
		if err != nil {
			log.Printf("初始化 IPGW 客户端失败，将在 %s 后重试：%v", retryDelay, err)
			if err := waitForRetry(ctx, retryDelay); err != nil {
				return err
			}
			continue
		}
		err = client.RunKeepAlive(ctx, opts)
		if err == nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		if err == context.Canceled || err == context.DeadlineExceeded || ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("保活循环异常退出，将在 %s 后重新初始化：%v", retryDelay, err)
		if err := waitForRetry(ctx, retryDelay); err != nil {
			return err
		}
	}
}

func waitForRetry(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// 简单打印 IPGW 状态，兼容在线与未在线两种情况
// 将 json.Number 安全转换为 float64
func numToFloat(n json.Number) float64 {
	f, err := n.Float64()
	if err != nil {
		return 0
	}
	return f
}

// 将 json.Number 安全转换为 int64
func numToInt(n json.Number) int64 {
	i, err := n.Int64()
	if err != nil {
		f, err2 := n.Float64()
		if err2 != nil {
			return 0
		}
		return int64(f)
	}
	return i
}

// 人类可读的流量格式，参考 Python 版 _sizeof_fmt，采用 1000 进制
func sizeofFmt(num float64) string {
	units := []string{"", "K", "M", "G", "T", "P", "E", "Z"}
	for _, u := range units {
		if num < 1000.0 {
			return fmt.Sprintf("%3.2f%sB", num, u)
		}
		num /= 1000.0
	}
	return fmt.Sprintf("%.2fYiB", num)
}

// 将总秒数格式化为类似 Python timedelta 的字符串
func formatDuration(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	days := sec / 86400
	sec %= 86400
	hours := sec / 3600
	sec %= 3600
	minutes := sec / 60
	seconds := sec % 60
	if days > 0 {
		return fmt.Sprintf("%d days, %02d:%02d:%02d", days, hours, minutes, seconds)
	}
	return fmt.Sprintf("%d:%02d:%02d", hours, minutes, seconds)
}

// 打印 IPGW 状态，参考 Python 版 print_ipgw_status
func printStatus(info *ipgw.RadUserInfo) {
	if info == nil {
		fmt.Println("无法获取 IPGW 状态")
		return
	}
	switch info.Error {
	case "ok":
		remain := numToFloat(info.RemainBytes)
		sum := numToFloat(info.SumBytes)
		total := remain + sum
		percentage := "N/A%"
		if total > 0 {
			percentage = fmt.Sprintf("%.3f%%", sum*100/total)
		}
		userBalance := numToFloat(info.UserBalance)
		userCharge := numToFloat(info.UserCharge)
		bytesIn := numToFloat(info.BytesIn)
		bytesOut := numToFloat(info.BytesOut)
		seconds := numToInt(info.SumSeconds)

		fmt.Printf("登录帐号\t%s\n", info.UserName)
		fmt.Printf("IP地址\t%s\n", info.OnlineIP)
		fmt.Printf("计费区间\t%s\n", info.BillingName)
		fmt.Printf("账户余额\t%.4f元\n", userBalance)
		fmt.Printf("本月已扣\t%.4f元\n", userCharge)
		fmt.Printf("本次流量\t下行%s 上行%s\n", sizeofFmt(bytesIn), sizeofFmt(bytesOut))
		fmt.Printf("本月流量\t%s / %s 已用%s\n", sizeofFmt(sum), sizeofFmt(total), percentage)
		fmt.Printf("在线时长\t%s\n", formatDuration(seconds))
	case "not_online_error":
		fmt.Printf("IP地址%s目前没有在线。\n", info.ClientIP)
	default:
		fmt.Printf("未知状态: error=%s, message=%s, ecode=%d\n", info.Error, info.ErrorMsg, info.Ecode)
	}
}

// 安装系统服务
func installService(kind string) error {
	var k service.Kind
	if kind == "" {
		if runtime.GOOS == "windows" {
			k = service.KindWindows
		} else {
			k = service.KindSystemd
		}
	} else {
		switch strings.ToLower(kind) {
		case "systemd":
			k = service.KindSystemd
		case "sysv", "service":
			k = service.KindSysV
		case "windows":
			k = service.KindWindows
		default:
			return fmt.Errorf("不支持的服务类型: %s", kind)
		}
	}
	if runtime.GOOS == "windows" && k != service.KindWindows {
		return fmt.Errorf("Windows 平台仅支持 windows 服务类型")
	}
	if runtime.GOOS != "windows" && k == service.KindWindows {
		return fmt.Errorf("非 Windows 平台无法安装 windows 服务")
	}
	opts := service.InstallOptions{Kind: k}
	return service.Install(opts)
}

// 卸载系统服务
func uninstallService(kind string) error {
	var k service.Kind
	if kind == "" {
		if runtime.GOOS == "windows" {
			k = service.KindWindows
		} else {
			k = service.KindSystemd
		}
	} else {
		switch strings.ToLower(kind) {
		case "systemd":
			k = service.KindSystemd
		case "sysv", "service":
			k = service.KindSysV
		case "windows":
			k = service.KindWindows
		default:
			return fmt.Errorf("不支持的服务类型: %s", kind)
		}
	}
	if runtime.GOOS == "windows" && k != service.KindWindows {
		return fmt.Errorf("Windows 平台仅支持 windows 服务类型")
	}
	if runtime.GOOS != "windows" && k == service.KindWindows {
		return fmt.Errorf("非 Windows 平台无法卸载 windows 服务")
	}
	opts := service.InstallOptions{Kind: k}
	return service.Uninstall(opts)
}
