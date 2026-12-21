package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	pathpkg "path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

//go:embed index.html
var indexHTML []byte

//go:embed static/*
var staticFS embed.FS

const (
	hostsFile       = "hosts.json"
	keyFile         = ".secret.key"
	defaultAddr     = "127.0.0.1:8080"
	maxPreviewBytes = 256 << 10 // 文本预览上限 256KB
	maxUploadBytes  = 1 << 30   // 单次上传上限 1GB
	connIdleTTL     = 5 * time.Minute
)

// -------- AES-GCM 加解密 --------
var masterKey []byte

func initMasterKey() error {
	if envKey := os.Getenv("WEBSSH_KEY"); envKey != "" {
		sum := sha256.Sum256([]byte(envKey))
		masterKey = sum[:]
		return nil
	}
	b, err := os.ReadFile(keyFile)
	if os.IsNotExist(err) {
		k := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, k); err != nil {
			return err
		}
		if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(k)), 0600); err != nil {
			return err
		}
		masterKey = k
		return nil
	}
	if err != nil {
		return err
	}
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != 32 {
		sum := sha256.Sum256(b)
		masterKey = sum[:]
		return nil
	}
	masterKey = k
	return nil
}

func encrypt(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return "enc:" + base64.StdEncoding.EncodeToString(ct), nil
}

func decrypt(cipherText string) (string, error) {
	if cipherText == "" || !strings.HasPrefix(cipherText, "enc:") {
		return cipherText, nil // 兼容旧版明文
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(cipherText, "enc:"))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return "", fmt.Errorf("密文长度异常")
	}
	pt, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// -------- 主机存储 --------
type Host struct {
	ID         string `json:"id"`
	Alias      string `json:"alias"`
	IP         string `json:"ip"`
	Port       int    `json:"port"`
	User       string `json:"user"`
	AuthType   string `json:"auth_type"`             // "password" | "key"
	Password   string `json:"password,omitempty"`    // 密码或私钥口令（落盘加密）
	PrivateKey string `json:"private_key,omitempty"` // PEM 私钥内容（落盘加密）
	HasSecret  bool   `json:"has_secret,omitempty"`  // 返回给前端时标记是否已存凭据
}

type HostStore struct {
	mu    sync.RWMutex
	Hosts []Host // 内存中保存解密后的副本，落盘前加密
}

func (s *HostStore) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(hostsFile)
	if os.IsNotExist(err) {
		s.Hosts = []Host{
			{ID: "1", Alias: "示例本机", IP: "127.0.0.1", Port: 22, User: "root", AuthType: "password"},
		}
		return s.saveLocked()
	}
	if err != nil {
		return err
	}
	var disk []Host
	if err := json.Unmarshal(b, &disk); err != nil {
		return err
	}
	needMigrate := false
	for i := range disk {
		if disk[i].AuthType == "" {
			disk[i].AuthType = "password"
		}
		if disk[i].Password != "" && !strings.HasPrefix(disk[i].Password, "enc:") {
			needMigrate = true
		}
		if disk[i].PrivateKey != "" && !strings.HasPrefix(disk[i].PrivateKey, "enc:") {
			needMigrate = true
		}
		if pw, err := decrypt(disk[i].Password); err == nil {
			disk[i].Password = pw
		}
		if pk, err := decrypt(disk[i].PrivateKey); err == nil {
			disk[i].PrivateKey = pk
		}
	}
	s.Hosts = disk
	if needMigrate {
		// 旧版明文凭据：加载后立刻加密回写，避免密码长期明文落盘
		if err := s.saveLocked(); err != nil {
			log.Printf("警告：旧版明文凭据加密回写失败: %v", err)
		} else {
			log.Printf("已将 hosts.json 中的旧版明文凭据迁移为加密存储")
		}
	}
	return nil
}

func (s *HostStore) saveLocked() error {
	disk := make([]Host, len(s.Hosts))
	for i, h := range s.Hosts {
		pw, err := encrypt(h.Password)
		if err != nil {
			return err
		}
		pk, err := encrypt(h.PrivateKey)
		if err != nil {
			return err
		}
		disk[i] = Host{
			ID:         h.ID,
			Alias:      h.Alias,
			IP:         h.IP,
			Port:       h.Port,
			User:       h.User,
			AuthType:   h.AuthType,
			Password:   pw,
			PrivateKey: pk,
		}
	}
	b, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(hostsFile, b, 0600)
}

func hostHasSecret(h Host) bool {
	if h.AuthType == "key" {
		return strings.TrimSpace(h.PrivateKey) != ""
	}
	return h.Password != ""
}

func (s *HostStore) ListSafe() []Host {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Host, len(s.Hosts))
	for i, h := range s.Hosts {
		out[i] = Host{
			ID:        h.ID,
			Alias:     h.Alias,
			IP:        h.IP,
			Port:      h.Port,
			User:      h.User,
			AuthType:  h.AuthType,
			HasSecret: hostHasSecret(h),
		}
	}
	return out
}

var (
	errHostNotFound = errors.New("主机不存在")
	errBadInput     = errors.New("参数错误")
)

func badInput(msg string) error { return fmt.Errorf("%w: %s", errBadInput, msg) }

func (s *HostStore) Upsert(h Host) (Host, error) {
	h.Alias = strings.TrimSpace(h.Alias)
	h.IP = strings.TrimSpace(h.IP)
	h.User = strings.TrimSpace(h.User)
	if h.Alias == "" || h.IP == "" || h.User == "" {
		return h, badInput("别名、IP 和账号不能为空")
	}
	if strings.ContainsAny(h.IP, " \t\r\n/\"'") {
		return h, badInput("IP/域名包含非法字符")
	}
	if strings.ContainsAny(h.User, " \t\r\n") {
		return h, badInput("账号包含非法字符")
	}
	if h.Port <= 0 {
		h.Port = 22
	}
	if h.Port > 65535 {
		return h, badInput("端口超出范围 (1-65535)")
	}
	if h.AuthType != "key" {
		h.AuthType = "password"
		h.PrivateKey = "" // 切换为密码登录时清掉残留私钥
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if h.ID == "" {
		h.ID = strconv.FormatInt(time.Now().UnixNano(), 10)
		if h.AuthType == "key" && strings.TrimSpace(h.PrivateKey) == "" {
			return h, badInput("私钥登录需要填写私钥")
		}
		if h.AuthType == "password" && h.Password == "" {
			return h, badInput("请填写登录密码")
		}
		s.Hosts = append(s.Hosts, h)
	} else {
		found := false
		for i := range s.Hosts {
			if s.Hosts[i].ID != h.ID {
				continue
			}
			// 编辑时若凭据留空，保留原有凭据（仅限认证方式未变时；切换认证方式不继承旧凭据）
			old := s.Hosts[i]
			if old.AuthType == h.AuthType {
				if h.Password == "" {
					h.Password = old.Password
				}
				if h.AuthType == "key" && strings.TrimSpace(h.PrivateKey) == "" {
					h.PrivateKey = old.PrivateKey
				}
			}
			if h.AuthType == "key" && strings.TrimSpace(h.PrivateKey) == "" {
				return h, badInput("私钥登录需要填写私钥")
			}
			if h.AuthType == "password" && h.Password == "" {
				return h, badInput("请填写登录密码")
			}
			s.Hosts[i] = h
			found = true
			break
		}
		if !found {
			// 前端传来的 ID 在服务端不存在（例如 hosts.json 被手工改动），按新增处理但沿用该 ID
			s.Hosts = append(s.Hosts, h)
		}
	}
	return h, s.saveLocked()
}

func (s *HostStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.Hosts[:0]
	for _, h := range s.Hosts {
		if h.ID != id {
			out = append(out, h)
		}
	}
	s.Hosts = out
	return s.saveLocked()
}

func (s *HostStore) Get(id string) (Host, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, h := range s.Hosts {
		if h.ID == id {
			return h, true
		}
	}
	return Host{}, false
}

// -------- SSH 与连接池 --------
func newSSHClient(h Host) (*ssh.Client, error) {
	var auths []ssh.AuthMethod
	if h.AuthType == "key" && strings.TrimSpace(h.PrivateKey) != "" {
		var signer ssh.Signer
		var err error
		if h.Password != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(h.PrivateKey), []byte(h.Password))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(h.PrivateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("私钥解析失败: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	} else {
		auths = append(auths, ssh.Password(h.Password))
	}

	cfg := &ssh.ClientConfig{
		User:            h.User,
		Auth:            auths,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         6 * time.Second,
	}
	return ssh.Dial("tcp", net.JoinHostPort(h.IP, strconv.Itoa(h.Port)), cfg)
}

type hostConn struct {
	client   *ssh.Client
	sftp     *sftp.Client
	lastUsed time.Time
}

func (c *hostConn) close() {
	if c.sftp != nil {
		_ = c.sftp.Close()
	}
	if c.client != nil {
		_ = c.client.Close()
	}
}

// ConnPool 复用每台主机的 SSH/SFTP 连接：系统信息轮询、文件浏览不再每次重新握手。
type ConnPool struct {
	mu sync.Mutex
	m  map[string]*hostConn
}

func NewConnPool() *ConnPool { return &ConnPool{m: make(map[string]*hostConn)} }

func (p *ConnPool) Get(h Host) (*hostConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c, ok := p.m[h.ID]; ok {
		if time.Since(c.lastUsed) < connIdleTTL {
			// 空闲超过 5 秒先做一次轻量探活，避免拿到已被 NAT/防火墙静默断开的连接
			if time.Since(c.lastUsed) < 5*time.Second {
				c.lastUsed = time.Now()
				return c, nil
			}
			if _, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil); err == nil {
				c.lastUsed = time.Now()
				return c, nil
			}
			c.close()
			delete(p.m, h.ID)
		} else {
			c.close()
			delete(p.m, h.ID)
		}
	}
	client, err := newSSHClient(h)
	if err != nil {
		return nil, err
	}
	sc, err := sftp.NewClient(client)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("启动 SFTP 子系统失败: %w", err)
	}
	c := &hostConn{client: client, sftp: sc, lastUsed: time.Now()}
	p.m[h.ID] = c
	return c, nil
}

// Drop 关闭并移除缓存连接；仅当缓存中仍是同一个连接时才移除，避免误关新建连接。
func (p *ConnPool) Drop(hostID string, c *hostConn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cur, ok := p.m[hostID]; ok && (c == nil || cur == c) {
		cur.close()
		delete(p.m, hostID)
	}
}

func (p *ConnPool) CloseAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, c := range p.m {
		c.close()
		delete(p.m, k)
	}
}

// withSFTP 执行一次文件操作，连接类错误时自动重连重试一次（仅用于幂等操作）。
func (p *ConnPool) withSFTP(store *HostStore, id string, fn func(*hostConn) error) (Host, error) {
	h, ok := store.Get(id)
	if !ok {
		return h, errHostNotFound
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		c, err := p.Get(h)
		if err != nil {
			return h, err
		}
		if err = fn(c); err == nil {
			return h, nil
		}
		lastErr = err
		p.Drop(h.ID, c)
	}
	return h, lastErr
}

// -------- 系统信息采集 --------
type SysInfo struct {
	OS     string `json:"os"`
	Uptime string `json:"uptime"`
	Load   string `json:"load"`
	Mem    string `json:"mem"`
	Disk   string `json:"disk"`
	Error  string `json:"error,omitempty"`
}

const sysInfoCmd = `echo "OS=$(uname -sr)"; echo "UP=$(uptime -p 2>/dev/null || uptime | awk -F'up ' '{print $2}' | awk -F',' '{print $1}')"; echo "LOAD=$(cat /proc/loadavg 2>/dev/null | awk '{print $1,$2,$3}')"; echo "MEM=$(free -h 2>/dev/null | awk '/Mem:/ {print $3"/"$2}')"; echo "DISK=$(df -h / 2>/dev/null | awk 'NR==2 {print $3"/"$2" ("$5")"}')"`

func collectSysInfo(store *HostStore, pool *ConnPool, id string) SysInfo {
	var info SysInfo
	_, err := pool.withSFTP(store, id, func(c *hostConn) error {
		info = SysInfo{}
		sess, err := c.client.NewSession()
		if err != nil {
			return err
		}
		defer sess.Close()
		var out bytes.Buffer
		sess.Stdout = &out
		if err := sess.Run(sysInfoCmd); err != nil {
			return err
		}
		for _, line := range strings.Split(out.String(), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			switch k {
			case "OS":
				info.OS = v
			case "UP":
				info.Uptime = v
			case "LOAD":
				info.Load = v
			case "MEM":
				info.Mem = v
			case "DISK":
				info.Disk = v
			}
		}
		return nil
	})
	if err != nil {
		return SysInfo{Error: err.Error()}
	}
	return info
}

// -------- HTTP 辅助 --------
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// cleanRemotePath 把任意输入规范为以 / 开头的远程绝对路径。
func cleanRemotePath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if p == "" {
		return ""
	}
	return pathpkg.Clean("/" + p)
}

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		origin := r.Header.Get("Origin")
		if origin == "" {
			return true
		}
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		return strings.EqualFold(u.Host, r.Host)
	},
}

type wsMsg struct {
	Type string `json:"type"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
}

// -------- 文件管理 --------
type fileEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	ModTime int64  `json:"mod_time"`
	IsDir   bool   `json:"is_dir"`
	IsLink  bool   `json:"is_link"`
}

func (s *server) handleFiles(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	p := cleanRemotePath(r.URL.Query().Get("path"))
	var (
		home  string
		real  string
		items []fileEntry
	)
	var notFound bool
	_, err := s.pool.withSFTP(s.store, id, func(c *hostConn) error {
		var err error
		home, err = c.sftp.Getwd()
		if err != nil || home == "" {
			home = "/"
		}
		real = p
		if real == "" {
			real = home
		}
		infos, err := c.sftp.ReadDir(real)
		if err != nil {
			notFound = os.IsNotExist(err)
			return err
		}
		entries := make([]fileEntry, 0, len(infos))
		for _, fi := range infos {
			name := fi.Name()
			full := pathpkg.Join(real, name)
			e := fileEntry{
				Name:    name,
				Path:    full,
				Size:    fi.Size(),
				Mode:    fi.Mode().String(),
				ModTime: fi.ModTime().Unix(),
				IsDir:   fi.IsDir(),
				IsLink:  fi.Mode()&os.ModeSymlink != 0,
			}
			if e.IsLink {
				// 符号链接：尽力解析目标，判断它是否指向目录
				if target, err := c.sftp.Stat(full); err == nil {
					e.IsDir = target.IsDir()
					if target.IsDir() {
						e.Size = 0
					} else {
						e.Size = target.Size()
					}
				}
			}
			entries = append(entries, e)
		}
		sort.Slice(entries, func(i, j int) bool {
			a, b := entries[i], entries[j]
			if a.IsDir != b.IsDir {
				return a.IsDir
			}
			return strings.ToLower(a.Name) < strings.ToLower(b.Name)
		})
		items = entries
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, errHostNotFound):
			writeErr(w, http.StatusNotFound, "主机不存在")
		case notFound:
			writeErr(w, http.StatusNotFound, "目录不存在: "+p)
		default:
			writeErr(w, http.StatusBadGateway, "读取目录失败: "+err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": real, "home": home, "entries": items})
}

func (s *server) handleFileDownload(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	p := cleanRemotePath(r.URL.Query().Get("path"))
	if p == "" || p == "/" {
		writeErr(w, http.StatusBadRequest, "缺少文件路径")
		return
	}
	h, ok := s.store.Get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "主机不存在")
		return
	}
	c, err := s.pool.Get(h)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "SSH 连接失败: "+err.Error())
		return
	}
	f, err := c.sftp.Open(p)
	if err != nil {
		s.pool.Drop(h.ID, c)
		writeErr(w, http.StatusBadGateway, "打开文件失败: "+err.Error())
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		writeErr(w, http.StatusBadGateway, "读取文件信息失败: "+err.Error())
		return
	}
	if st.IsDir() {
		writeErr(w, http.StatusBadRequest, "不支持直接下载目录")
		return
	}
	name := pathpkg.Base(p)
	ascii := strings.Map(func(r rune) rune {
		if r < 32 || r > 126 || r == '"' || r == '\\' {
			return '_'
		}
		return r
	}, name)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+ascii+"\"; filename*=UTF-8''"+url.PathEscape(name))
	http.ServeContent(w, r, name, st.ModTime(), f)
}

func (s *server) handleFileRead(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	p := cleanRemotePath(r.URL.Query().Get("path"))
	if p == "" || p == "/" {
		writeErr(w, http.StatusBadRequest, "缺少文件路径")
		return
	}
	var (
		data      []byte
		total     int64
		truncated bool
	)
	_, err := s.pool.withSFTP(s.store, id, func(c *hostConn) error {
		f, err := c.sftp.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if st.IsDir() {
			return badInput("这是目录，无法作为文本预览")
		}
		total = st.Size()
		buf := make([]byte, maxPreviewBytes+1)
		n, err := io.ReadFull(f, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		if n > maxPreviewBytes {
			n = maxPreviewBytes
			truncated = true
		}
		data = buf[:n]
		return nil
	})
	if err != nil {
		if errors.Is(err, errHostNotFound) {
			writeErr(w, http.StatusNotFound, "主机不存在")
		} else if errors.Is(err, errBadInput) {
			writeErr(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), errBadInput.Error()+": "))
		} else {
			writeErr(w, http.StatusBadGateway, "读取文件失败: "+err.Error())
		}
		return
	}
	binary := bytes.IndexByte(data, 0) >= 0
	if !binary && !utf8.Valid(data) {
		// 截断可能切在多字节字符中间，去掉尾部不完整字节后再判断
		trimmed := data
		for i := 0; i < 3 && len(trimmed) > 0 && !utf8.Valid(trimmed); i++ {
			trimmed = trimmed[:len(trimmed)-1]
		}
		if utf8.Valid(trimmed) {
			data = trimmed
		} else {
			binary = true
		}
	}
	resp := map[string]any{"binary": binary, "size": total, "truncated": truncated}
	if !binary {
		resp["content"] = string(data)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleFileUpload(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	dir := cleanRemotePath(r.URL.Query().Get("dir"))
	if dir == "" {
		writeErr(w, http.StatusBadRequest, "缺少目标目录")
		return
	}
	h, ok := s.store.Get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "主机不存在")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		writeErr(w, http.StatusBadRequest, "上传请求格式错误: "+err.Error())
		return
	}
	c, err := s.pool.Get(h)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "SSH 连接失败: "+err.Error())
		return
	}
	uploaded := make([]string, 0, 1)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				writeErr(w, http.StatusRequestEntityTooLarge, "文件超过上传大小限制 (1GB)")
			} else {
				writeErr(w, http.StatusBadRequest, "解析上传内容失败: "+err.Error())
			}
			return
		}
		rawName := part.FileName()
		if rawName == "" {
			_ = part.Close()
			continue
		}
		name := pathpkg.Base(strings.ReplaceAll(rawName, "\\", "/"))
		if name == "" || name == "." || name == ".." || name == "/" {
			_ = part.Close()
			continue
		}
		dst := pathpkg.Join(dir, name)
		f, err := c.sftp.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
		if err != nil {
			_ = part.Close()
			s.pool.Drop(h.ID, c)
			writeErr(w, http.StatusBadGateway, "创建远程文件失败: "+err.Error())
			return
		}
		_, cpErr := io.Copy(f, part)
		closeErr := f.Close()
		_ = part.Close()
		if cpErr != nil || closeErr != nil {
			_ = c.sftp.Remove(dst)
			s.pool.Drop(h.ID, c)
			if cpErr != nil {
				writeErr(w, http.StatusBadGateway, "上传中断: "+cpErr.Error())
			} else {
				writeErr(w, http.StatusBadGateway, "写入远程文件失败: "+closeErr.Error())
			}
			return
		}
		uploaded = append(uploaded, name)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "uploaded": uploaded})
}

type fileOpReq struct {
	ID      string `json:"id"`
	Op      string `json:"op"`       // mkdir | rename | delete
	Path    string `json:"path"`     // 目标路径
	NewPath string `json:"new_path"` // rename 时的新路径
}

func (s *server) handleFileOp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req fileOpReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	p := cleanRemotePath(req.Path)
	if p == "" || p == "/" {
		writeErr(w, http.StatusBadRequest, "不允许操作根目录")
		return
	}
	var action func(c *hostConn) error
	switch req.Op {
	case "mkdir":
		action = func(c *hostConn) error {
			if err := c.sftp.MkdirAll(p); err != nil {
				return fmt.Errorf("创建目录失败: %w", err)
			}
			return nil
		}
	case "rename":
		np := cleanRemotePath(req.NewPath)
		if np == "" || np == "/" || np == p {
			writeErr(w, http.StatusBadRequest, "新路径无效")
			return
		}
		action = func(c *hostConn) error {
			if err := c.sftp.Rename(p, np); err != nil {
				return fmt.Errorf("重命名失败: %w", err)
			}
			return nil
		}
	case "delete":
		action = func(c *hostConn) error {
			st, err := c.sftp.Lstat(p)
			if err != nil {
				return fmt.Errorf("目标不存在: %w", err)
			}
			if st.IsDir() {
				if err := c.sftp.RemoveAll(p); err != nil {
					return fmt.Errorf("删除目录失败: %w", err)
				}
				return nil
			}
			if err := c.sftp.Remove(p); err != nil {
				return fmt.Errorf("删除文件失败: %w", err)
			}
			return nil
		}
	default:
		writeErr(w, http.StatusBadRequest, "不支持的操作")
		return
	}
	if _, err := s.pool.withSFTP(s.store, req.ID, action); err != nil {
		if errors.Is(err, errHostNotFound) {
			writeErr(w, http.StatusNotFound, "主机不存在")
		} else {
			writeErr(w, http.StatusBadGateway, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// -------- 服务端 --------
type server struct {
	store *HostStore
	pool  *ConnPool
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(indexHTML)
}

func (s *server) handleHosts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.store.ListSafe())
	case http.MethodPost:
		var h Host
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&h); err != nil {
			writeErr(w, http.StatusBadRequest, "请求格式错误")
			return
		}
		saved, err := s.store.Upsert(h)
		if err != nil {
			if errors.Is(err, errBadInput) {
				writeErr(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), errBadInput.Error()+": "))
			} else {
				writeErr(w, http.StatusInternalServerError, "保存失败: "+err.Error())
			}
			return
		}
		// 配置变更后丢弃旧连接，确保下次使用新凭据
		s.pool.Drop(saved.ID, nil)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": saved.ID})
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if id == "" {
			writeErr(w, http.StatusBadRequest, "缺少主机 ID")
			return
		}
		if err := s.store.Delete(id); err != nil {
			writeErr(w, http.StatusInternalServerError, "删除失败: "+err.Error())
			return
		}
		s.pool.Drop(id, nil)
		w.WriteHeader(http.StatusNoContent)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *server) handleSysInfo(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if _, ok := s.store.Get(id); !ok {
		writeErr(w, http.StatusNotFound, "主机不存在")
		return
	}
	writeJSON(w, http.StatusOK, collectSysInfo(s.store, s.pool, id))
}

func wsError(ws *websocket.Conn, msg string) {
	_ = ws.WriteMessage(websocket.BinaryMessage, []byte("\r\n\x1b[31m"+msg+"\x1b[0m\r\n"))
}

func (s *server) handleWS(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	h, ok := s.store.Get(id)
	if !ok {
		http.Error(w, "host not found", http.StatusNotFound)
		return
	}
	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 32
	}

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()
	ws.SetReadLimit(1 << 20)

	client, err := newSSHClient(h)
	if err != nil {
		wsError(ws, "SSH 连接失败: "+err.Error())
		return
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		wsError(ws, "创建会话失败: "+err.Error())
		return
	}
	defer sess.Close()

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		wsError(ws, "申请 PTY 失败: "+err.Error())
		return
	}

	stdin, err := sess.StdinPipe()
	if err != nil {
		wsError(ws, "创建标准输入失败: "+err.Error())
		return
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		wsError(ws, "创建标准输出失败: "+err.Error())
		return
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		wsError(ws, "创建标准错误失败: "+err.Error())
		return
	}
	if err := sess.Shell(); err != nil {
		wsError(ws, "启动 Shell 失败: "+err.Error())
		return
	}

	var wsMu sync.Mutex
	writeWS := func(data []byte) bool {
		wsMu.Lock()
		defer wsMu.Unlock()
		if err := ws.WriteMessage(websocket.BinaryMessage, data); err != nil {
			_ = ws.Close()
			return false
		}
		return true
	}

	done := make(chan struct{})
	pump := func(rc io.Reader) {
		buf := make([]byte, 32*1024)
		for {
			n, err := rc.Read(buf)
			if n > 0 {
				if !writeWS(buf[:n]) {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go func() { pump(stdout); close(done) }()
	go pump(stderr)

	// 浏览器 -> SSH：二进制帧是终端输入，文本帧是控制指令（如 resize）
	go func() {
		for {
			mt, msgBytes, err := ws.ReadMessage()
			if err != nil {
				// 浏览器已断开：主动关闭会话，让上面的 pump 尽快退出
				_ = stdin.Close()
				_ = sess.Close()
				return
			}
			if mt == websocket.TextMessage {
				var m wsMsg
				if json.Unmarshal(msgBytes, &m) == nil && m.Type == "resize" {
					if m.Cols > 0 && m.Rows > 0 {
						_ = sess.WindowChange(m.Rows, m.Cols)
					}
					continue
				}
				// 文本帧不是合法控制指令则忽略（输入应使用二进制帧）
				continue
			}
			if _, err := stdin.Write(msgBytes); err != nil {
				return
			}
		}
	}()

	<-done
}

func (s *server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/static/", http.FileServer(http.FS(staticFS)))
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/hosts", s.handleHosts)
	mux.HandleFunc("/api/sysinfo", s.handleSysInfo)
	mux.HandleFunc("/ws/ssh", s.handleWS)
	mux.HandleFunc("/api/files", s.handleFiles)
	mux.HandleFunc("/api/files/download", s.handleFileDownload)
	mux.HandleFunc("/api/files/read", s.handleFileRead)
	mux.HandleFunc("/api/files/upload", s.handleFileUpload)
	mux.HandleFunc("/api/files/op", s.handleFileOp)
	return mux
}

// resolveDataDir 让 hosts.json / .secret.key 始终相对于程序所在目录定位，
// 避免从其他工作目录启动（快捷方式、任务计划等）时读到空配置甚至重新生成密钥。
func resolveDataDir() string {
	if d := strings.TrimSpace(os.Getenv("WEBSSH_DATA_DIR")); d != "" {
		_ = os.Chdir(d)
		wd, _ := os.Getwd()
		return wd
	}
	exe, err := os.Executable()
	if err != nil {
		wd, _ := os.Getwd()
		return wd
	}
	dir := filepath.Dir(exe)
	_, errHosts := os.Stat(filepath.Join(dir, hostsFile))
	_, errKey := os.Stat(filepath.Join(dir, keyFile))
	if errHosts == nil || errKey == nil {
		_ = os.Chdir(dir)
		return dir
	}
	wd, _ := os.Getwd()
	return wd
}

// browserURL 把监听地址转换为浏览器可访问的地址（监听 0.0.0.0/:: 时改用 127.0.0.1）。
func browserURL(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://" + addr + "/"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/"
}

func main() {
	dataDir := resolveDataDir()
	log.Printf("数据目录: %s", dataDir)
	if err := initMasterKey(); err != nil {
		log.Fatal("初始化加密密钥失败:", err)
	}
	store := &HostStore{}
	if err := store.Load(); err != nil {
		log.Fatal("加载主机列表失败:", err)
	}
	pool := NewConnPool()
	defer pool.CloseAll()
	srv := &server{store: store, pool: pool}
	mux := srv.routes()

	addr := strings.TrimSpace(os.Getenv("WEBSSH_ADDR"))
	if addr == "" {
		addr = defaultAddr
	}
	host, _, err := net.SplitHostPort(addr)
	if err == nil && (host == "" || host == "0.0.0.0" || host == "::") {
		log.Printf("⚠ 正在监听 %s（所有网卡）且未启用登录认证，请仅在可信网络中这样使用", addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("监听 %s 失败（端口可能已被占用，可用环境变量 WEBSSH_ADDR 更换端口）: %v", addr, err)
	}
	url := browserURL(addr)
	log.Printf("启动成功（纯离线版）: %s （监听地址可用环境变量 WEBSSH_ADDR 修改）", url)
	if os.Getenv("WEBSSH_NO_BROWSER") == "" {
		// 等服务开始接收请求后，自动用系统默认浏览器打开控制台
		go func() {
			time.Sleep(150 * time.Millisecond)
			if err := openBrowser(url); err != nil {
				log.Printf("自动打开浏览器失败，请手动访问 %s （%v）", url, err)
			}
		}()
	}
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	log.Fatal(httpSrv.Serve(ln))
}
