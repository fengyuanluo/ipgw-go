package ipgw

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/html"
)

const (
	ssoTarget  = "https://pass.neu.edu.cn/tpass/login?service=http%3A%2F%2Fipgw.neu.edu.cn%2Fsrun_portal_sso%3Fac_id%3D1"
	ipgwBase   = "http://ipgw.neu.edu.cn"
	userAgent  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:94.0) Gecko/20100101 Firefox/94.0"
	maxRetries = 5
)

// 登录结果枚举，对应 Python 版本的 LoginResult
type LoginResult int

const (
	LoginSuccessful LoginResult = iota
	UsernameOrPasswordError
	AttemptReachLimit
	UserAlreadyOnlineError
	ArrearageUserError
	NoResponseDataError
)

// 统一身份认证页面信息
type SSOPage struct {
	FormLT          string
	FormExecution   string
	FormDestination string
	RSAPublicKey    string
}

// rad_user_info 返回的关键信息（在线和未在线两种情况复用同一结构）
type RadUserInfo struct {
	Error       string      `json:"error"`
	ErrorMsg    string      `json:"error_msg"`
	Ecode       int         `json:"ecode"`
	BillingName string      `json:"billing_name"`
	UserName    string      `json:"user_name"`
	OnlineIP    string      `json:"online_ip"`
	ClientIP    string      `json:"client_ip"`
	RemainBytes json.Number `json:"remain_bytes"`
	SumBytes    json.Number `json:"sum_bytes"`
	BytesIn     json.Number `json:"bytes_in"`
	BytesOut    json.Number `json:"bytes_out"`
	UserBalance json.Number `json:"user_balance"`
	UserCharge  json.Number `json:"user_charge"`
	SumSeconds  json.Number `json:"sum_seconds"`
}

type portalLoginResp struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type logoutResp struct {
	Ecode    int    `json:"ecode"`
	ErrorMsg string `json:"error_msg"`
}

type batchLogoutResp struct {
	Code int `json:"code"`
}

// 认证相关错误类型
type UnionAuthError struct{}

func (e *UnionAuthError) Error() string { return "用户名或密码错误" }

type BackendError struct{ Page string }

func (e *BackendError) Error() string { return "后端错误页面" }

type UnknownPageError struct{ Title string }

func (e *UnknownPageError) Error() string { return "未知的统一认证页面: " + e.Title }

type IPNotOnlineError struct{}

func (e *IPNotOnlineError) Error() string { return "IP 当前不在线" }

// Portal 端返回的未预期错误
type PortalError struct {
	Code    int
	Message string
}

func (e *PortalError) Error() string {
	return fmt.Sprintf("IPGW 返回未知错误: code=%d message=%s", e.Code, e.Message)
}

// HTTP 客户端封装，复用连接并设置统一头部
type Client struct {
	httpClient *http.Client
}

// IPGW 封装，对应 Python 版本的 IPGW 类
type IPGW struct {
	client  *Client
	ssoPage *SSOPage
	acID    string
}

// 保活模式
type KeepAliveMode int

const (
	KeepAliveModeRelogin    KeepAliveMode = iota + 1 // 已登录则先下线再重新登录
	KeepAliveModeCloudflare                          // 已登录则进行 Cloudflare 下载保活
)

// 保活参数
type KeepAliveOptions struct {
	Mode     KeepAliveMode
	Interval time.Duration
	Bytes    int64
	Username string
	Password string
}

func init() {
	rand.Seed(time.Now().UnixNano())
}

// 创建底层 HTTP Client
func newHTTPClient(bypassProxy bool) *http.Client {
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
	}
	if !bypassProxy {
		transport.Proxy = http.ProxyFromEnvironment
	}
	// 启用 CookieJar，以便在统一认证和 IPGW 接口之间自动携带 Cookie，行为与 Python requests.Session 一致
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		Jar:       jar,
	}
}

// 构造 Client
func NewClient(bypassProxy bool) *Client {
	return &Client{httpClient: newHTTPClient(bypassProxy)}
}

// 生成带公共头部的请求
func (c *Client) newRequest(ctx context.Context, method, rawURL string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "zh-CN")
	// 不显式设置 Accept-Encoding，交由 net/http 自动处理 gzip 解压，否则会导致拿到压缩后的 HTML/JSON 内容
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Connection", "keep-alive")
	return req, nil
}

// 统一入口：初始化 IPGW，会获取 SSO 页面信息和 ac_id
func NewIPGW(ctx context.Context, bypassProxy bool) (*IPGW, error) {
	client := NewClient(bypassProxy)
	acID, err := getIPGWSessionAcID(ctx, client)
	if err != nil {
		return nil, err
	}
	ssoPage, err := ssoPrepare(ctx, client)
	if err != nil {
		return nil, err
	}
	return &IPGW{client: client, ssoPage: ssoPage, acID: acID}, nil
}

// 登录入口，对应 Python IPGW.login
func (i *IPGW) Login(ctx context.Context, username, password string) (LoginResult, error) {
	token, err := ssoLogin(ctx, i.client, i.ssoPage, username, password, i.acID)
	if err != nil {
		var ue *UnionAuthError
		if errors.As(err, &ue) {
			return UsernameOrPasswordError, nil
		}
		return 0, err
	}
	resp, err := loginFromSSO(ctx, i.client, token, i.acID)
	if err != nil {
		return 0, err
	}
	if resp.Code == 0 && resp.Message == "success" {
		return LoginSuccessful, nil
	}
	if resp.Code == 1 && resp.Message == "E2616: Arrearage users." {
		return ArrearageUserError, nil
	}
	if resp.Code == 1 && resp.Message == "no_response_data_error" {
		return NoResponseDataError, nil
	}
	return 0, &PortalError{Code: resp.Code, Message: resp.Message}
}

// 获取当前 rad_user_info 状态，对应 Python IPGW.get_status
func (i *IPGW) GetStatus(ctx context.Context, mustSuccess bool) (*RadUserInfo, error) {
	var last *RadUserInfo
	for attempt := 0; attempt < maxRetries; attempt++ {
		info, err := getInfo(ctx, i.client)
		if err != nil {
			return nil, err
		}
		last = info
		if !mustSuccess {
			break
		}
		if strings.TrimSpace(info.BillingName) == "" {
			log.Printf("暂时无法获取账号信息，重试中……")
			time.Sleep(time.Second)
			continue
		}
		break
	}
	if mustSuccess && last != nil && strings.TrimSpace(last.BillingName) == "" {
		log.Printf("错误：暂时无法获取完整账号信息。")
	}
	return last, nil
}

// 下线当前 IP 对应的账号，对应 Python advanced_logout
func (i *IPGW) AdvancedLogout(ctx context.Context, username, ipAddr string) error {
	result, err := logout(ctx, i.client, username, ipAddr, i.acID)
	if err != nil {
		return err
	}
	if result.Ecode == 0 {
		return nil
	}
	if result.ErrorMsg == "你没有在线。" {
		return &IPNotOnlineError{}
	}
	return &PortalError{Code: result.Ecode, Message: result.ErrorMsg}
}

// 批量下线所有设备，对应 Python batch_logout
func (i *IPGW) BatchLogout(ctx context.Context) error {
	resp, err := batchLogout(ctx, i.client)
	if err != nil {
		return err
	}
	switch resp.Code {
	case 0:
		return nil
	case 1:
		return &IPNotOnlineError{}
	default:
		return &PortalError{Code: resp.Code, Message: "batch logout unknown code"}
	}
}

// 运行保活循环，根据配置选择模式
func (i *IPGW) RunKeepAlive(ctx context.Context, opts KeepAliveOptions) error {
	if opts.Interval <= 0 {
		opts.Interval = 5 * time.Minute
	}
	ticker := time.NewTicker(opts.Interval)
	defer ticker.Stop()

	for {
		if err := i.keepAliveOnce(ctx, opts); err != nil {
			log.Printf("保活执行失败: %v", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// 单次保活逻辑
func (i *IPGW) keepAliveOnce(ctx context.Context, opts KeepAliveOptions) error {
	status, err := i.GetStatus(ctx, false)
	if err != nil {
		return err
	}
	switch status.Error {
	case "not_online_error":
		lr, err := i.Login(ctx, opts.Username, opts.Password)
		if err != nil {
			return err
		}
		if lr != LoginSuccessful {
			return fmt.Errorf("保活登录失败: %v", lr)
		}
		log.Printf("保活：检测到未登录，已重新登录。")
		return nil
	case "ok":
		if opts.Mode == KeepAliveModeRelogin {
			if status.UserName == "" || status.OnlineIP == "" {
				return errors.New("当前在线信息缺少用户名或 IP，无法重新登录")
			}
			if err := i.AdvancedLogout(ctx, status.UserName, status.OnlineIP); err != nil {
				return err
			}
			lr, err := i.Login(ctx, opts.Username, opts.Password)
			if err != nil {
				return err
			}
			if lr != LoginSuccessful {
				return fmt.Errorf("保活重新登录失败: %v", lr)
			}
			log.Printf("保活：已注销并重新登录。")
			return nil
		}
		if opts.Mode == KeepAliveModeCloudflare {
			if err := downloadCloudflareIPv4(ctx, opts.Bytes); err != nil {
				return err
			}
			log.Printf("保活：已通过 Cloudflare 下载保活，字节数=%d。", opts.Bytes)
			return nil
		}
		return nil
	default:
		return fmt.Errorf("未知的 IPGW 状态: %s", status.Error)
	}
}

// === 下层协议细节实现 ===

// 获取 ac_id，对应 Python get_ipgw_session_acid
func getIPGWSessionAcID(ctx context.Context, c *Client) (string, error) {
	req, err := c.newRequest(ctx, http.MethodGet, ipgwBase, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	u := resp.Request.URL
	acID := u.Query().Get("ac_id")
	if acID == "" {
		return "", errors.New("无法从 IPGW 会话中解析 ac_id")
	}
	return acID, nil
}

// 准备统一认证页面，对应 Python SSO_prepare
func ssoPrepare(ctx context.Context, c *Client) (*SSOPage, error) {
	req, err := c.newRequest(ctx, http.MethodGet, ssoTarget, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	page, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	doc, err := html.Parse(bytes.NewReader(page))
	if err != nil {
		return nil, err
	}
	form := findElementByID(doc, "loginForm")
	if form == nil {
		return nil, errors.New("未找到登录表单 loginForm")
	}
	action := getAttr(form, "action")
	var lt, execution string
	var loginJSSrc string
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "input" {
			id := getAttr(n, "id")
			name := getAttr(n, "name")
			if id == "lt" {
				lt = getAttr(n, "value")
			}
			if name == "execution" {
				execution = getAttr(n, "value")
			}
		}
		if n.Type == html.ElementNode && n.Data == "script" {
			src := getAttr(n, "src")
			if strings.Contains(src, "login_neu.js") {
				loginJSSrc = src
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	if lt == "" || execution == "" || action == "" {
		return nil, errors.New("统一认证页面缺少必要字段")
	}
	if loginJSSrc == "" {
		return nil, errors.New("统一认证页面缺少 login_neu.js")
	}
	publicKey, err := extractLoginPageRSAPublicKey(ctx, c, loginJSSrc)
	if err != nil {
		return nil, err
	}
	return &SSOPage{FormLT: lt, FormExecution: execution, FormDestination: action, RSAPublicKey: publicKey}, nil
}

// 执行统一认证登录，对应 Python SSO_login
func ssoLogin(ctx context.Context, c *Client, page *SSOPage, username, password, acID string) (string, error) {
	encryptedPassword, err := rsaEncryptUsernamePassword(username, password, page.RSAPublicKey)
	if err != nil {
		return "", err
	}
	form := url.Values{}
	form.Set("rsa", encryptedPassword)
	form.Set("ul", fmt.Sprintf("%d", len(username)))
	form.Set("pl", fmt.Sprintf("%d", len(password)))
	form.Set("lt", page.FormLT)
	form.Set("execution", page.FormExecution)
	form.Set("_eventId", "submit")

	targetURL := "https://pass.neu.edu.cn" + page.FormDestination
	req, err := c.newRequest(ctx, http.MethodPost, targetURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	title := parseHTMLTitle(body)
	if title == "" {
		return "", &BackendError{Page: string(body)}
	}
	switch title {
	case "IP控制网关":
		ticket := resp.Request.URL.Query().Get("ticket")
		if ticket == "" {
			return "", errors.New("登录成功但未获得 ticket")
		}
		return ticket, nil
	case "智慧东大--统一身份认证":
		return "", &UnionAuthError{}
	case "智慧东大":
		// 邮箱未验证场景，按照 Python 逻辑重新拉起一次登录
		skippedURL := fmt.Sprintf("https://pass.neu.edu.cn/tpass/login?service=http%%3A%%2F%%2Fipgw.neu.edu.cn%%2Fsrun_portal_sso%%3Fac_id%%3D%s", acID)
		req2, err := c.newRequest(ctx, http.MethodGet, skippedURL, nil)
		if err != nil {
			return "", err
		}
		resp2, err := c.httpClient.Do(req2)
		if err != nil {
			return "", err
		}
		defer resp2.Body.Close()
		ticket := resp2.Request.URL.Query().Get("ticket")
		if ticket == "" {
			return "", errors.New("跳过邮箱验证后未获得 ticket")
		}
		return ticket, nil
	default:
		return "", &UnknownPageError{Title: title}
	}
}

func extractLoginPageRSAPublicKey(ctx context.Context, c *Client, scriptSrc string) (string, error) {
	baseURL, err := url.Parse("https://pass.neu.edu.cn")
	if err != nil {
		return "", err
	}
	srcURL, err := url.Parse(scriptSrc)
	if err != nil {
		return "", err
	}
	loginJSURL := baseURL.ResolveReference(srcURL).String()
	req, err := c.newRequest(ctx, http.MethodGet, loginJSURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	matches := regexp.MustCompile(`publicKeyStr\s*=\s*"([^"]+)"`).FindSubmatch(body)
	if len(matches) != 2 {
		return "", errors.New("无法从 login_neu.js 中解析 publicKeyStr")
	}
	return string(matches[1]), nil
}

func rsaEncryptUsernamePassword(username, password, publicKeyB64 string) (string, error) {
	der, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil {
		return "", err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", err
	}
	publicKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return "", errors.New("统一认证 publicKeyStr 不是 RSA 公钥")
	}
	ciphertext, err := rsa.EncryptPKCS1v15(crand.Reader, publicKey, []byte(username+password))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// 使用 ticket 登录 IPGW，对应 Python login_from_sso
func loginFromSSO(ctx context.Context, c *Client, ssoToken, acID string) (*portalLoginResp, error) {
	qToken := url.QueryEscape(ssoToken)
	loginURL := fmt.Sprintf("%s/v1/srun_portal_sso?ac_id=%s&ticket=%s", ipgwBase, acID, qToken)
	req, err := c.newRequest(ctx, http.MethodGet, loginURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Referer", fmt.Sprintf("%s/srun_portal_sso?ac_id=%s&ticket=%s", ipgwBase, acID, qToken))
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var r portalLoginResp
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

// 查询 rad_user_info，对应 Python get_info
func getInfo(ctx context.Context, c *Client) (*RadUserInfo, error) {
	now := time.Now().UnixMilli()
	cb := jqCallbackID()
	infoURL := fmt.Sprintf("%s/cgi-bin/rad_user_info?callback=%s_%d&_=%d", ipgwBase, cb, now, now)
	req, err := c.newRequest(ctx, http.MethodGet, infoURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	jsonText, err := unwrapJavascriptJSON(string(body))
	if err != nil {
		return nil, err
	}
	var info RadUserInfo
	if err := json.Unmarshal([]byte(jsonText), &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// 注销当前 IP 对应账号，对应 Python logout
func logout(ctx context.Context, c *Client, username, ip, acID string) (*logoutResp, error) {
	now := time.Now().UnixMilli()
	cb := jqCallbackID()
	logoutURL := fmt.Sprintf("%s/cgi-bin/srun_portal?callback=%s_%d&action=logout&username=%s&ip=%s&ac_id=%s&_=%d",
		ipgwBase, cb, now, url.QueryEscape(username), url.QueryEscape(ip), acID, now)
	req, err := c.newRequest(ctx, http.MethodGet, logoutURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	jsonText, err := unwrapJavascriptJSON(string(body))
	if err != nil {
		return nil, err
	}
	var r logoutResp
	if err := json.Unmarshal([]byte(jsonText), &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// 批量注销，对应 Python batch_logout
func batchLogout(ctx context.Context, c *Client) (*batchLogoutResp, error) {
	req, err := c.newRequest(ctx, http.MethodPost, ipgwBase+"/v1/batch-online-drop", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	jsonText, err := unwrapJavascriptJSON(string(body))
	if err != nil {
		return nil, err
	}
	var r batchLogoutResp
	if err := json.Unmarshal([]byte(jsonText), &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// 仅使用 IPv4 从 Cloudflare 下载指定大小文件实现保活
func downloadCloudflareIPv4(ctx context.Context, size int64) error {
	if size <= 0 {
		return nil
	}
	urlStr := fmt.Sprintf("https://speed.cloudflare.com/__down?during=download&bytes=%d", size)
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Minute}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}

// 解析 HTML 中的 title
func parseHTMLTitle(body []byte) string {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return ""
	}
	var title string
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "title" && n.FirstChild != nil {
			title = strings.TrimSpace(n.FirstChild.Data)
			return
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			if title != "" {
				return
			}
			walk(child)
		}
	}
	walk(doc)
	return title
}

// 查找指定 id 的元素
func findElementByID(n *html.Node, id string) *html.Node {
	if n.Type == html.ElementNode {
		for _, a := range n.Attr {
			if a.Key == "id" && a.Val == id {
				return n
			}
		}
	}
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		if found := findElementByID(child, id); found != nil {
			return found
		}
	}
	return nil
}

// 获取节点属性
func getAttr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

// 去掉 jQuery 包裹的 JSON：jQueryxxx({}) -> {}
func unwrapJavascriptJSON(text string) (string, error) {
	start := strings.IndexByte(text, '{')
	end := strings.LastIndexByte(text, '}')
	if start == -1 || end == -1 || end < start {
		return "", errors.New("无法从响应中解析 JSON")
	}
	return text[start : end+1], nil
}

// 生成 jQuery 风格的 callback id
func jqCallbackID() string {
	const digits = "0123456789"
	b := make([]byte, 17)
	for i := range b {
		b[i] = digits[rand.Intn(len(digits))]
	}
	// 参考 Python 实现：jQuery1124 + 17 位随机数 + "_" + 时间戳
	now := time.Now().UnixMilli()
	return fmt.Sprintf("jQuery1124%s_%d", string(b), now)
}

// 根据字符串解析保活模式
func ParseKeepAliveMode(mode string) KeepAliveMode {
	switch strings.ToLower(mode) {
	case "cloudflare":
		return KeepAliveModeCloudflare
	default:
		return KeepAliveModeRelogin
	}
}
