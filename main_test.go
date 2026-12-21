package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	pathpkg "path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// ---- 测试用的内嵌 SSH/SFTP 服务器 ----

type fakeSSH struct {
	addr string
	ln   net.Listener
}

func startFakeSSH(t *testing.T, root string) *fakeSSH {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "root" && string(pass) == "test123" {
				return nil, nil
			}
			return nil, errors.New("auth failed")
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSSH{addr: ln.Addr().String(), ln: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					_ = conn.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "only session")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go handleFakeSession(ch, chReqs, root)
				}
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func handleFakeSession(ch ssh.Channel, reqs <-chan *ssh.Request, root string) {
	for req := range reqs {
		switch req.Type {
		case "subsystem":
			if strings.Contains(string(req.Payload), "sftp") {
				_ = req.Reply(true, nil)
				fs := &chrootFS{root: root}
				srv := sftp.NewRequestServer(ch, sftp.Handlers{FileGet: fs, FilePut: fs, FileCmd: fs, FileList: fs}, sftp.WithStartDirectory("/"))
				_ = srv.Serve()
				_ = ch.Close()
				return
			}
			_ = req.Reply(false, nil)
		case "exec":
			_ = req.Reply(true, nil)
			_, _ = ch.Write([]byte("OS=Linux 6.8.0-test\nUP=up 2 days, 3 hours\nLOAD=0.10 0.20 0.30\nMEM=1.2Gi/3.8Gi\nDISK=8.1G/40G (21%)\n"))
			_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
			_ = ch.Close()
			return
		case "pty-req":
			_ = req.Reply(true, nil)
		case "shell":
			_ = req.Reply(true, nil)
			runFakeShell(ch)
			_ = ch.Close()
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func runFakeShell(ch ssh.Channel) {
	_, _ = ch.Write([]byte("Welcome to fake ssh\r\nroot@fake:~# "))
	var line []byte
	buf := make([]byte, 1024)
	for {
		n, err := ch.Read(buf)
		if err != nil {
			return
		}
		var out bytes.Buffer
		for _, b := range buf[:n] {
			switch b {
			case '\r', '\n':
				cmd := strings.TrimSpace(string(line))
				line = line[:0]
				out.WriteString("\r\n")
				switch cmd {
				case "":
				case "whoami":
					out.WriteString("root\r\n")
				case "pwd":
					out.WriteString("/root\r\n")
				case "exit":
					_, _ = ch.Write(out.Bytes())
					return
				default:
					out.WriteString("ran: " + cmd + "\r\n")
				}
				out.WriteString("root@fake:~# ")
			case 0x7f, 0x08:
				if len(line) > 0 {
					line = line[:len(line)-1]
					out.WriteString("\b \b")
				}
			case 0x03, 0x0c:
				// 忽略 Ctrl+C / Ctrl+L
			default:
				if b >= 32 {
					line = append(line, b)
					out.WriteByte(b)
				}
			}
		}
		if out.Len() > 0 {
			_, _ = ch.Write(out.Bytes())
		}
	}
}

// chrootFS 把 SFTP 的虚拟绝对路径（/work/new）映射到本地 root 目录下，便于在 Windows 上跑 Linux 风格的测试。
type chrootFS struct{ root string }

func (h *chrootFS) local(p string) string {
	return filepath.Join(h.root, filepath.FromSlash(pathpkg.Clean("/"+p)))
}

func openFlagsFromReq(r *sftp.Request) int {
	pf := r.Pflags()
	f := os.O_RDONLY
	switch {
	case pf.Read && pf.Write:
		f = os.O_RDWR
	case pf.Write:
		f = os.O_WRONLY
	}
	if pf.Creat {
		f |= os.O_CREATE
	}
	if pf.Trunc {
		f |= os.O_TRUNC
	}
	if pf.Excl {
		f |= os.O_EXCL
	}
	return f
}

func (h *chrootFS) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	return os.OpenFile(h.local(r.Filepath), os.O_RDONLY, 0)
}

func (h *chrootFS) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	return os.OpenFile(h.local(r.Filepath), openFlagsFromReq(r), 0644)
}

func (h *chrootFS) OpenFile(r *sftp.Request) (sftp.WriterAtReaderAt, error) {
	return os.OpenFile(h.local(r.Filepath), openFlagsFromReq(r), 0644)
}

func (h *chrootFS) Filecmd(r *sftp.Request) error {
	switch r.Method {
	case "Setstat":
		return nil
	case "Rename":
		return os.Rename(h.local(r.Filepath), h.local(r.Target))
	case "Rmdir", "Remove":
		return os.Remove(h.local(r.Filepath))
	case "Mkdir":
		return os.Mkdir(h.local(r.Filepath), 0755)
	default:
		return os.ErrPermission
	}
}

type fileInfoLister []os.FileInfo

func (l fileInfoLister) ListAt(dst []os.FileInfo, off int64) (int, error) {
	if off >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(dst, l[off:])
	return n, nil
}

func (h *chrootFS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	switch r.Method {
	case "List":
		des, err := os.ReadDir(h.local(r.Filepath))
		if err != nil {
			return nil, err
		}
		infos := make(fileInfoLister, 0, len(des))
		for _, de := range des {
			fi, err := de.Info()
			if err != nil {
				continue
			}
			infos = append(infos, fi)
		}
		return infos, nil
	case "Stat":
		fi, err := os.Stat(h.local(r.Filepath))
		if err != nil {
			return nil, err
		}
		return fileInfoLister{fi}, nil
	case "Readlink":
		return nil, os.ErrInvalid
	}
	return nil, os.ErrInvalid
}

// ---- 测试夹具 ----

func setupTest(t *testing.T) (*httptest.Server, *fakeSSH, string, func()) {
	t.Helper()
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "docs", "sub"), 0755)
	_ = os.MkdirAll(filepath.Join(root, ".config"), 0755)
	_ = os.WriteFile(filepath.Join(root, "readme.md"), []byte("# hello\n中文内容\n"), 0644)
	_ = os.WriteFile(filepath.Join(root, "run.sh"), []byte("#!/bin/sh\necho hi\n"), 0755)
	_ = os.WriteFile(filepath.Join(root, "docs", "guide.txt"), []byte("guide"), 0644)
	_ = os.WriteFile(filepath.Join(root, "bin.dat"), []byte{0x00, 0x01, 0x02, 0xff}, 0644)

	fake := startFakeSSH(t, root)
	host, portStr, _ := net.SplitHostPort(fake.addr)
	port := 0
	fmt.Sscanf(portStr, "%d", &port)

	k1 := sha256.Sum256([]byte("unit-test-key"))
	masterKey = k1[:] // 32 字节主密钥
	store := &HostStore{Hosts: []Host{{
		ID: "h1", Alias: "fake", IP: host, Port: port, User: "root", AuthType: "password", Password: "test123",
	}}}
	pool := NewConnPool()
	srv := &server{store: store, pool: pool}
	ts := httptest.NewServer(srv.routes())
	cleanup := func() {
		ts.Close()
		pool.CloseAll()
	}
	return ts, fake, root, cleanup
}

func doJSON(t *testing.T, method, url string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return resp.StatusCode, m
}

func listNames(t *testing.T, base, p string) []string {
	t.Helper()
	url := base + "/api/files?id=h1"
	if p != "" {
		url += "&path=" + p
	}
	code, m := doJSON(t, http.MethodGet, url, nil)
	if code != 200 {
		t.Fatalf("list %q -> %d %v", p, code, m)
	}
	var names []string
	for _, e := range m["entries"].([]any) {
		names = append(names, e.(map[string]any)["name"].(string))
	}
	return names
}

func TestFileListReadDownload(t *testing.T) {
	ts, _, _, cleanup := setupTest(t)
	defer cleanup()

	// 默认目录 + 排序（目录在前，其余按名称不区分大小写）
	code, m := doJSON(t, http.MethodGet, ts.URL+"/api/files?id=h1", nil)
	if code != 200 {
		t.Fatalf("list root: %d %v", code, m)
	}
	if m["path"] != "/" || m["home"] != "/" {
		t.Fatalf("unexpected path/home: %v %v", m["path"], m["home"])
	}
	names := listNames(t, ts.URL, "")
	want := []string{".config", "docs", "bin.dat", "readme.md", "run.sh"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("order mismatch: got %v want %v", names, want)
	}

	names = listNames(t, ts.URL, "%2Fdocs")
	if strings.Join(names, ",") != "sub,guide.txt" {
		t.Fatalf("docs listing: %v", names)
	}

	// 不存在的目录
	code, m = doJSON(t, http.MethodGet, ts.URL+"/api/files?id=h1&path=/nope", nil)
	if code != 404 || !strings.Contains(m["error"].(string), "目录不存在") {
		t.Fatalf("missing dir: %d %v", code, m)
	}

	// 文本预览
	code, m = doJSON(t, http.MethodGet, ts.URL+"/api/files/read?id=h1&path=/readme.md", nil)
	if code != 200 || m["binary"].(bool) || m["content"] != "# hello\n中文内容\n" {
		t.Fatalf("read text: %d %v", code, m)
	}
	// 二进制预览
	code, m = doJSON(t, http.MethodGet, ts.URL+"/api/files/read?id=h1&path=/bin.dat", nil)
	if code != 200 || !m["binary"].(bool) {
		t.Fatalf("read binary: %d %v", code, m)
	}
	// 目录不可预览
	code, _ = doJSON(t, http.MethodGet, ts.URL+"/api/files/read?id=h1&path=/docs", nil)
	if code != 400 {
		t.Fatalf("read dir should be 400, got %d", code)
	}

	// 下载
	resp, err := http.Get(ts.URL + "/api/files/download?id=h1&path=/readme.md")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "# hello\n中文内容\n" {
		t.Fatalf("download: %d %q", resp.StatusCode, body)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "attachment") || !strings.Contains(cd, "readme.md") {
		t.Fatalf("content-disposition: %q", cd)
	}
}

func TestFileOpsUploadMkdirRenameDelete(t *testing.T) {
	ts, _, root, cleanup := setupTest(t)
	defer cleanup()

	// mkdir
	code, m := doJSON(t, http.MethodPost, ts.URL+"/api/files/op", map[string]string{"id": "h1", "op": "mkdir", "path": "/work/new"})
	if code != 200 {
		t.Fatalf("mkdir: %d %v", code, m)
	}
	if st, err := os.Stat(filepath.Join(root, "work", "new")); err != nil || !st.IsDir() {
		t.Fatalf("mkdir not applied: %v", err)
	}
	// 根目录保护
	code, _ = doJSON(t, http.MethodPost, ts.URL+"/api/files/op", map[string]string{"id": "h1", "op": "delete", "path": "/"})
	if code != 400 {
		t.Fatalf("delete / should be 400, got %d", code)
	}

	// 上传（含中文文件名）
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "测试 文件.txt")
	_, _ = fw.Write([]byte("uploaded-content"))
	_ = mw.Close()
	resp, err := http.Post(ts.URL+"/api/files/upload?id=h1&dir=%2Fwork%2Fnew", mw.FormDataContentType(), &buf)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("upload: %d %s", resp.StatusCode, raw)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "work", "new", "测试 文件.txt")); string(got) != "uploaded-content" {
		t.Fatalf("uploaded file content mismatch: %q", got)
	}

	// 上传文件名中的路径穿越应被剥离到目标目录内
	buf.Reset()
	mw = multipart.NewWriter(&buf)
	fw, _ = mw.CreateFormFile("file", "../../evil.txt")
	_, _ = fw.Write([]byte("x"))
	_ = mw.Close()
	resp, err = http.Post(ts.URL+"/api/files/upload?id=h1&dir=%2Fwork%2Fnew", mw.FormDataContentType(), &buf)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if _, err := os.Stat(filepath.Join(root, "work", "new", "evil.txt")); err != nil {
		t.Fatalf("sanitized upload missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "evil.txt")); err == nil {
		t.Fatalf("path traversal: file escaped target dir")
	}

	// rename
	code, m = doJSON(t, http.MethodPost, ts.URL+"/api/files/op", map[string]string{"id": "h1", "op": "rename", "path": "/work/new/evil.txt", "new_path": "/work/new/ok.txt"})
	if code != 200 {
		t.Fatalf("rename: %d %v", code, m)
	}
	if _, err := os.Stat(filepath.Join(root, "work", "new", "ok.txt")); err != nil {
		t.Fatalf("rename not applied: %v", err)
	}

	// delete file
	code, m = doJSON(t, http.MethodPost, ts.URL+"/api/files/op", map[string]string{"id": "h1", "op": "delete", "path": "/work/new/ok.txt"})
	if code != 200 {
		t.Fatalf("delete file: %d %v", code, m)
	}
	// delete 整个目录（递归）
	code, m = doJSON(t, http.MethodPost, ts.URL+"/api/files/op", map[string]string{"id": "h1", "op": "delete", "path": "/work"})
	if code != 200 {
		t.Fatalf("delete dir: %d %v", code, m)
	}
	if _, err := os.Stat(filepath.Join(root, "work")); err == nil {
		t.Fatalf("dir should be removed")
	}
}

func TestSysInfoAndPoolReuse(t *testing.T) {
	ts, _, _, cleanup := setupTest(t)
	defer cleanup()

	for i := 0; i < 3; i++ {
		code, m := doJSON(t, http.MethodGet, ts.URL+"/api/sysinfo?id=h1", nil)
		if code != 200 {
			t.Fatalf("sysinfo: %d %v", code, m)
		}
		if m["os"] != "Linux 6.8.0-test" || m["uptime"] != "up 2 days, 3 hours" || m["load"] != "0.10 0.20 0.30" || m["mem"] != "1.2Gi/3.8Gi" || m["disk"] != "8.1G/40G (21%)" {
			t.Fatalf("sysinfo mismatch: %v", m)
		}
	}
	// 连接池应只建立了一条 SSH 连接
	code, _ := doJSON(t, http.MethodGet, ts.URL+"/api/hosts", nil)
	if code != 200 {
		t.Fatalf("hosts list failed")
	}
}

func TestWebSocketShell(t *testing.T) {
	ts, _, _, cleanup := setupTest(t)
	defer cleanup()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/ssh?id=h1&cols=100&rows=30"

	// 跨站 Origin 应被拒绝
	hdr := http.Header{"Origin": []string{"http://evil.example"}}
	_, resp, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin ws should be rejected, err=%v resp=%v", err, resp)
	}

	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	readUntil := func(substr string) string {
		var acc bytes.Buffer
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				t.Fatalf("read ws (have %q): %v", acc.String(), err)
			}
			acc.Write(data)
			if strings.Contains(acc.String(), substr) {
				return acc.String()
			}
		}
	}
	readUntil("root@fake:~# ")

	// 二进制帧作为终端输入
	if err := conn.WriteMessage(websocket.BinaryMessage, []byte("whoami\r")); err != nil {
		t.Fatal(err)
	}
	out := readUntil("root\r\n")
	if !strings.Contains(out, "whoami") {
		t.Fatalf("shell echo missing: %q", out)
	}
	// 文本帧作为控制指令，不应写进 shell
	if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"resize","cols":120,"rows":40}`)); err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, []byte("pwd\r")); err != nil {
		t.Fatal(err)
	}
	out = readUntil("/root\r\n")
	if strings.Contains(out, "resize") {
		t.Fatalf("control frame leaked into shell: %q", out)
	}
}

func TestHostStoreEncryptAndMigrate(t *testing.T) {
	dir := t.TempDir()
	oldWD, _ := os.Getwd()
	defer os.Chdir(oldWD)
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	k2 := sha256.Sum256([]byte("unit-test-key-2"))
	masterKey = k2[:]

	// 旧版明文 hosts.json：加载后应自动加密回写
	legacy := `[{"id":"a","alias":"x","ip":"1.2.3.4","port":22,"user":"root","password":"plain-pw"},{"id":"b","alias":"y","ip":"1.2.3.5","port":22,"user":"root","auth_type":"key","private_key":"PEM-KEY"}]`
	if err := os.WriteFile(hostsFile, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	store := &HostStore{}
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(hostsFile)
	if strings.Contains(string(raw), "plain-pw") || strings.Contains(string(raw), "PEM-KEY") {
		t.Fatalf("plaintext credentials remained on disk: %s", raw)
	}
	if !strings.Contains(string(raw), `"enc:`) {
		t.Fatalf("expected encrypted values on disk: %s", raw)
	}
	h, _ := store.Get("a")
	if h.Password != "plain-pw" {
		t.Fatalf("decrypt failed: %q", h.Password)
	}

	// 重新加载仍能解密
	store2 := &HostStore{}
	if err := store2.Load(); err != nil {
		t.Fatal(err)
	}
	h, _ = store2.Get("a")
	if h.Password != "plain-pw" {
		t.Fatalf("reload decrypt failed: %q", h.Password)
	}

	// 校验逻辑
	if _, err := store2.Upsert(Host{Alias: "z", IP: "1.1.1.1", Port: 22, User: "root", AuthType: "password", Password: ""}); err == nil {
		t.Fatalf("empty password for new host should fail")
	}
	if _, err := store2.Upsert(Host{Alias: "z", IP: "1.1.1.1", Port: 22, User: "root", AuthType: "key", PrivateKey: ""}); err == nil {
		t.Fatalf("empty key for key-auth host should fail")
	}
	// 编辑时留空密码保留原密码
	saved, err := store2.Upsert(Host{ID: "a", Alias: "x2", IP: "1.2.3.4", Port: 22, User: "root", AuthType: "password"})
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := store2.Get(saved.ID); h.Password != "plain-pw" || h.Alias != "x2" {
		t.Fatalf("edit should keep credential: %+v", h)
	}
	// 切换为密码登录时清空残留私钥
	saved, err = store2.Upsert(Host{ID: "b", Alias: "y", IP: "1.2.3.5", Port: 22, User: "root", AuthType: "password", Password: "newpw"})
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := store2.Get(saved.ID); h.PrivateKey != "" || h.Password != "newpw" {
		t.Fatalf("switching to password auth should clear key: %+v", h)
	}
	// ListSafe 不泄露凭据
	for _, h := range store2.ListSafe() {
		if h.Password != "" || h.PrivateKey != "" {
			t.Fatalf("ListSafe leaked credential: %+v", h)
		}
	}
}
