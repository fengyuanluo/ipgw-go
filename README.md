# ipgw-go

一个使用 Go 语言实现的东北大学 IP 控制网关（IPGW）命令行客户端与守护进程，认证逻辑完全基于原有 `ipgw-py-manager` 的实现，提供跨平台（Windows / Linux）支持与可配置的定时保活功能。

## 功能特性

- 统一身份认证登录 NEU IPGW，完整复刻原 Python 版本的认证流程：
  - 访问统一认证登录页，解析表单参数（`lt`、`execution`、`action`）
  - 从 `login_neu.js` 提取 `publicKeyStr`，按新版 SSO 逻辑提交 RSA 加密后的账号密码获取 `ticket`
  - 使用 `ticket` 调用 IPGW `srun_portal_sso` 完成登录
- IPGW 状态识别：
  - 查询 `rad_user_info` 识别在线/未在线、计费区间、流量、余额等
  - 支持重试以规避 IPGW 偶发不返回账号信息的 bug
- 登录/登出：
  - `login`：如果当前 IP 未在线则执行登录
  - `logout`：当前 IP 在线时仅注销本 IP 对应会话
- 定时保活（可配置方式与间隔）：
  - **模式一 `relogin`**：先检查是否登录，未登录则登录；已登录则注销当前会话后重新登录
  - **模式二 `cloudflare`**：先检查是否登录，未登录则登录；已登录则通过 IPv4 下载 Cloudflare 指定大小测速文件保活
- 跨平台运行与服务注册：
  - Windows 可安装为系统服务
  - Linux 支持 systemd 和 SysV init 两种服务安装方式
- 最小配置只需要账号和密码，可选拓展保活、代理等高级选项。

## 项目结构

```text
ipgw-go/
├── cmd/
│   └── ipgw-go/           # 主命令行入口（main.go）
├── internal/
│   ├── config/            # 配置结构与 config.json 加载
│   ├── ipgw/              # 认证流程、状态查询、保活逻辑
│   └── service/           # Windows / Linux 服务安装实现
├── go.mod
├── go.sum
└── README.md
```

## 编译与安装

> 需要 Go 1.25 或更高版本。

### 本地编译

```bash
git clone <your-repo-url>
cd ipgw-go

go build -o ipgw-go ./cmd/ipgw-go
```

生成的二进制：

- Linux：`./ipgw-go`
- Windows：`ipgw-go.exe`

### 交叉编译示例

```bash
# Windows x86_64
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o dist/ipgw-go-windows-amd64.exe ./cmd/ipgw-go

# Linux x86_64
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o dist/ipgw-go-linux-amd64 ./cmd/ipgw-go

# Linux ARM64
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o dist/ipgw-go-linux-arm64 ./cmd/ipgw-go
```

## 配置与运行

### 最简使用（仅账号与密码）

你可以完全通过命令行参数提供账号和密码，无需配置文件：

```bash
# 一次性登录
./ipgw-go login -username 20180001 -password '你的密码'

# 查看当前状态
./ipgw-go status -username 20180001 -password '你的密码'

# 注销当前 IP 对应会话
./ipgw-go logout -username 20180001 -password '你的密码'

# 守护进程 + 定时保活（模式一：relogin）
./ipgw-go daemon \
  -username 20180001 \
  -password '你的密码' \
  -keepalive-mode=relogin \
  -keepalive-interval=300s
```

### 使用配置文件 `config.json`

默认配置文件路径为 **与可执行文件同目录下的 `config.json`**。示例：

```json
{
  "username": "20180001",
  "password": "你的密码",
  "bypass_system_proxy": false,
  "keep_alive": {
    "enabled": true,
    "interval_seconds": 300,
    "mode": "cloudflare",
    "bytes": 10485760
  }
}
```

字段说明：

- `username` / `password`：统一认证账号与密码（必填）
- `bypass_system_proxy`：是否跳过系统代理（对应 Python 版的 `bypass_proxy`）
- `keep_alive.enabled`：是否启用保活
- `keep_alive.interval_seconds`：保活间隔（秒）
- `keep_alive.mode`：
  - `relogin`：已登录时注销并重新登录
  - `cloudflare`：已登录时按指定 `bytes` 从 Cloudflare 下载测速文件
- `keep_alive.bytes`：`cloudflare` 模式时下载文件的字节数

命令行参数始终优先于配置文件，比如：

```bash
./ipgw-go daemon -keepalive-mode=relogin
```

会覆盖 config.json 中设置的 `keep_alive.mode`。

## 命令行参数

入口命令位于 `cmd/ipgw-go/main.go`，支持以下操作（action）：

- `login`：登录网关
- `logout`：注销当前 IP 对应会话
- `status`：查看当前 IPGW 状态
- `daemon`：以守护进程运行，按配置执行定时保活
- `install-service`：安装系统服务
- `uninstall-service`：卸载系统服务

常用参数：

- `-config`：配置文件路径（默认与可执行文件同目录下的 `config.json`）
- `-username` / `-password`：登录账号与密码
- `-bypass-system-proxy`：跳过系统代理
- `-keepalive-mode`：`relogin` 或 `cloudflare`
- `-keepalive-interval`：保活间隔（如 `300s`、`5m`、`1h`）
- `-keepalive-bytes`：Cloudflare 保活下载大小（字节）
- `-service-kind`：服务类型（`systemd` / `sysv` / `windows`）
- `-verbose`：输出详细日志

## 服务安装与守护运行

### Linux 上作为 systemd 服务运行

```bash
# 需要 root 权限
sudo ./ipgw-go install-service -service-kind=systemd

sudo systemctl start ipgw-go
sudo systemctl status ipgw-go
```

卸载：

```bash
sudo ./ipgw-go uninstall-service -service-kind=systemd
```

### Linux 上作为 SysV init 服务运行

```bash
sudo ./ipgw-go install-service -service-kind=sysv
sudo service ipgw-go start
```

卸载：

```bash
sudo ./ipgw-go uninstall-service -service-kind=sysv
```

### Windows 上作为系统服务运行

以管理员身份打开终端：

```powershell
ipgw-go.exe install-service -service-kind=windows
```

之后可在“服务管理器”中查看/控制 `ipgw-go` 服务，或通过：

```powershell
sc stop ipgw-go
sc start ipgw-go
```

卸载：

```powershell
ipgw-go.exe uninstall-service -service-kind=windows
```

## 许可证

本项目遵循 MIT 协议发布，根目录下的 `LICENSE` 文件即为完整协议文本。该协议允许在保留原版权与许可声明的前提下，对本项目及其修改版本进行使用、复制、修改和再分发。

## 参考与致谢

- 本项目的认证流程与接口设计基于开源项目 [Neboer/ipgw-py-manager](https://github.com/Neboer/ipgw-py-manager)（MIT License）进行 Go 语言重写与扩展。
- 感谢原作者 尼哥 (Neboer) 喵

## Github Actions 构建

仓库中提供了 Github Action 工作流，可在 CI 环境下并行构建：

- Windows x86_64 可执行文件（`.exe`）
- Linux x86_64 与 ARM64 双架构二进制文件

构建产物默认输出到 `dist/` 目录，可根据需要扩展上传制品等步骤。
