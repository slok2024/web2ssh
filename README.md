# WebSSH 轻量控制台

一个**单文件、纯离线、开箱即用**的 Web SSH 客户端：Go 后端 + 内嵌 xterm.js 前端，编译后只有一个 exe，双击运行会自动用默认浏览器打开控制台。界面参考 FinalShell：**左侧文件管理 + 右侧终端 + 底部命令输入栏**，同时带有主机资产管理和服务器系统信息监控。

![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20x86-0078D6?logo=windows&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

<img width="1740" height="798" alt="screenshot-files" src="https://github.com/user-attachments/assets/aa50b40f-4ae6-428b-84c9-e02c7c073f8d" />


## ✨ 功能特性

- **主机管理**：添加 / 编辑 / 删除 / 搜索主机，支持密码登录与 PEM 私钥登录（可带私钥口令），凭据落盘前使用 AES-256-GCM 加密。
- **Web 终端**：基于 xterm.js，全键盘交互、自适应窗口大小、可调字体、全屏、断线提示与一键重连。
- **文件管理（SFTP）**：连接后自动打开远程目录，支持
  - 目录树展开 + 文件列表（名称 / 大小 / 修改时间 / 权限）
  - 单击选中、双击目录进入、双击文本文件直接预览（二进制自动识别）
  - 新建文件夹、上传（多选，覆盖前确认）、下载、重命名、删除（二次确认，目录递归删除）
  - 路径栏回车直达任意目录、上级目录、刷新、拖动分隔条调整面板宽度、一键隐藏面板
- **底部命令输入栏**：像 FinalShell 一样在底部输入命令并发送到终端，支持多行、历史命令（浏览器本地保存）、`历史` 弹层。
- **系统信息监控**：每 3 秒通过复用的 SSH 连接刷新内核、运行时长、负载、内存、根分区磁盘占用。
- **连接池复用**：文件浏览与系统信息轮询共用同一条 SSH/SFTP 连接，不会每次重新握手。
- **单文件离线部署**：xterm.js 等静态资源全部 `go:embed` 进 exe，目标机器无需安装任何运行时、Node 或联网。
- **自动打开浏览器**：启动监听成功后调用系统 API 拉起默认浏览器（`WEBSSH_NO_BROWSER=1` 可关闭）。

## 🚀 快速开始

### 方式一：直接使用 Release

1. 打开 [Releases](../../releases) 页面下载对应版本：
   - `webssh-64.exe`：64 位 Windows（Windows 10/11、Server 2016+）
   - `webssh-32.exe`：32 位 Windows（老系统 / 32 位系统）
2. 把 exe 放到**任意独立文件夹**里，双击运行。
3. 程序会启动本地服务并自动打开浏览器访问 `http://127.0.0.1:8080/`。
4. 在页面中添加主机（地址、端口、账号、密码或私钥），点击「连接」即可。

> 首次运行会在 exe 同目录自动生成 `hosts.json`（主机配置）与 `.secret.key`（本地加密密钥），**请不要把这两个文件提交到 Git 或发给他人**。

### 方式二：从源码运行

需要 Go 1.26 及以上版本：

```bash
git clone https://github.com/<your-name>/<repo-name>.git
cd <repo-name>
go test ./...        # 可选：运行内置自动化测试
go run .             # 或 go build -o build/webssh.exe .
```

## ⚙️ 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `WEBSSH_ADDR` | `127.0.0.1:8080` | 监听地址。默认仅本机可访问；设为 `0.0.0.0:8080` 可供局域网访问（**无登录认证，谨慎使用**） |
| `WEBSSH_DATA_DIR` | exe 所在目录 | `hosts.json` 与 `.secret.key` 的存放目录 |
| `WEBSSH_KEY` | 空 | 自定义主密钥（任意字符串，经 SHA-256 派生），设置后不再使用 `.secret.key` |
| `WEBSSH_NO_BROWSER` | 空 | 设为任意非空值可禁止启动后自动打开浏览器 |

PowerShell 示例：

```powershell
$env:WEBSSH_ADDR = "127.0.0.1:8090"
.\webssh-64.exe
```

## 📖 使用说明

### 主机管理

- 表单填写：别名、IP/域名、端口（默认 22）、账号、认证方式（密码 / 私钥）、密码（或私钥口令）。
- 私钥登录：选择「私钥登录」后，把 PEM 格式私钥粘贴到下方文本框；私钥有口令时填在密码框。
- 编辑主机时，密码 / 私钥 / 口令**留空表示保留原值**；切换认证方式不会继承旧凭据。
- 主机列表支持按别名、IP、账号实时搜索；连接地址旁可一键复制 `user@ip:port`。

### 终端工作台

点击「连接」后进入工作台，从左到右、从上到下依次是：

1. **顶部栏**：主机信息、连接状态（连接中 / 已连接 / 已断开）、重连、隐藏文件面板、字体大小、立即刷新系统信息、全屏、关闭。
2. **系统信息条**：内核版本、运行时长、平均负载、内存占用、根分区磁盘。
3. **文件管理面板**：
   - 工具栏：`↑ 上级`、`刷新`、`新建文件夹`、`上传`、`下载`、`重命名`、`删除`。
   - 路径栏：显示当前远程路径，输入新路径后按 `Enter` 跳转，`Esc` 取消。
   - 目录树：点击三角展开/收起，点击名称跳转；默认展开主目录，并自动定位到当前目录。
   - 文件列表：单击选中，双击目录进入，双击文件打开预览；预览窗内可直接下载。
4. **终端区域**：标准 SSH Shell 交互。
5. **底部命令输入栏**：输入命令后 `Enter` 发送到终端；`Shift+Enter` 换行；`↑/↓` 翻历史命令；`历史` 按钮弹出最近 30 条；`Ctrl+L` 清屏。

| 快捷键 / 操作 | 作用 |
| --- | --- |
| `Enter`（命令输入栏） | 发送命令到终端（多行会按行依次发送） |
| `Shift+Enter` | 输入栏内换行 |
| `↑` / `↓` | 浏览历史命令（单行输入时生效） |
| `Ctrl+L`（命令输入栏） | 清屏并回到终端 |
| `Esc` | 关闭预览 / 退出全屏 / 从输入栏回到终端 |

![预览与文件管理](docs/screenshot-preview.jpg)

## 🔐 安全说明（请务必阅读）

本项目定位为**个人本机 / 可信内网使用的轻量运维工具**，默认按"最小暴露面"设计，但仍需注意：

1. **无登录认证**：任何能访问该端口的人都能使用已保存的主机连接服务器。因此默认只监听 `127.0.0.1`；如果改为 `0.0.0.0` 或放到公网，请自行在前方加反向代理 + 鉴权（如 Nginx Basic Auth / Authelia）并启用 HTTPS。
2. **凭据加密**：`hosts.json` 中的密码、私钥、口令均以 AES-256-GCM 加密存储；密钥来自 `.secret.key` 或 `WEBSSH_KEY`。这能防止配置文件被误传、误备份时直接泄露明文，但**能读到 exe 同目录文件的人仍可解密**，请保护好 `.secret.key`。
3. **旧版明文迁移**：若 `hosts.json` 中存在旧版明文密码 / 私钥，启动时会自动加密并回写磁盘。
4. **不校验 SSH 主机指纹**：当前未实现 `known_hosts` 校验，存在中间人攻击风险；请只在可信网络中使用，对安全要求高的环境建议改用原生 SSH 客户端。
5. **WebSocket 同源校验**：已校验 `Origin`，防止其他网页跨站连接本地终端；下载、上传与文件操作接口也仅面向本机页面设计。
6. **敏感文件勿入库**：`hosts.json`、`.secret.key`、`*.exe` 等已在 `.gitignore` 中排除，发布前请确认 `git status` 不包含它们。

## 🗂️ 项目结构

```text
.
├── main.go               # 后端入口：主机存储与加密、SSH/SFTP 连接池、文件 API、WebSocket 终端、系统信息
├── browser_windows.go    # Windows：ShellExecuteW 打开默认浏览器
├── browser_other.go      # macOS / Linux：open / xdg-open
├── main_test.go          # 内置模拟 SSH/SFTP 服务器的集成测试
├── index.html            # 前端单页：主机管理、终端工作台、文件管理、命令输入栏（go:embed 内嵌）
├── static/               # 离线内嵌的前端依赖（xterm.js、addon-fit）
│   ├── xterm.min.js
│   ├── xterm.min.css
│   └── addon-fit.min.js
├── docs/                 # README 截图
├── go.mod
├── go.sum
├── .gitignore
└── LICENSE
```

## 🛠️ 开发与构建

```bash
# 运行测试（含 SSH/SFTP、WebSocket、加密迁移等集成测试）
go test ./...

# 本机架构构建
go build -trimpath -ldflags "-s -w" -o build/webssh.exe .

# 交叉编译 64 位 Windows
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o build/webssh-64.exe .

# 交叉编译 32 位 Windows
CGO_ENABLED=0 GOOS=windows GOARCH=386 go build -trimpath -ldflags "-s -w" -o build/webssh-32.exe .
```

PowerShell 下把 `CGO_ENABLED=0 GOOS=...` 换成逐条 `$env:CGO_ENABLED="0"`、`$env:GOARCH="amd64"` 即可。

### 技术栈

- [Go](https://go.dev/) + 标准库 `net/http`
- [gorilla/websocket](https://github.com/gorilla/websocket)：浏览器与后端之间的终端数据通道
- [golang.org/x/crypto/ssh](https://pkg.go.dev/golang.org/x/crypto/ssh)：SSH 连接、PTY、Shell
- [pkg/sftp](https://github.com/pkg/sftp)：SFTP 文件管理
- [xterm.js](https://xtermjs.org/)（离线内嵌）：浏览器终端模拟

### 后端接口一览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/api/hosts` | 主机列表（不返回任何凭据） |
| `POST` | `/api/hosts` | 新增或更新主机 |
| `DELETE` | `/api/hosts?id=` | 删除主机 |
| `GET` | `/api/sysinfo?id=` | 采集主机系统信息 |
| `GET` | `/ws/ssh?id=&cols=&rows=` | WebSocket 终端（二进制帧为终端数据，文本帧为 `resize` 控制指令） |
| `GET` | `/api/files?id=&path=` | 列出远程目录 |
| `GET` | `/api/files/read?id=&path=` | 文本预览（最多 256 KB，自动识别二进制） |
| `GET` | `/api/files/download?id=&path=` | 下载文件（支持断点续传所需的 Range 请求） |
| `POST` | `/api/files/upload?id=&dir=` | 上传文件（multipart，单次上限 1 GB） |
| `POST` | `/api/files/op` | 文件操作：`mkdir` / `rename` / `delete` |

## 📌 已知限制与后续计划

- 大文件上传 / 下载暂无进度条与断点续传；图片等二进制文件仅支持下载，不支持在线预览。
- 文件操作仅支持在树形目录中浏览，未提供批量选择、拖拽上传、压缩/解压。
- 系统信息采集面向 Linux（依赖 `uptime`、`free`、`df`、`/proc/loadavg`），其他系统部分字段会显示为空。
- 暂未实现 SSH 主机指纹校验（known_hosts）、登录认证、终端分屏 / 多标签。

欢迎提 Issue 或 PR 一起完善。

## 🙏 致谢

- [xterm.js](https://github.com/xtermjs/xterm.js) 及其 FitAddon 插件
- [gorilla/websocket](https://github.com/gorilla/websocket)、[pkg/sftp](https://github.com/pkg/sftp)、[golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto)

## 📄 License

[MIT](LICENSE)
