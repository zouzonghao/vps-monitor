# VPS Monitor

一个基于终端的实时多服务器监控工具，通过 SSH 连接采集远程 VPS 的 CPU、内存、磁盘、网络流量等指标，并以交互式 TUI 表格形式展示。

## 特性

- 实时 SSH 采集：基于 `golang.org/x/crypto/ssh`，通过单次远程命令同时拉取 CPU/内存/磁盘/网络/运行时长
- 终端 TUI 界面：基于 [tview](https://github.com/rivo/tview) + [tcell](https://github.com/gdamore/tcell)，支持排序、热键、列高亮
- TOFU + 已知主机校验：首次连接自动写入 `known_hosts`，检测到指纹变更时返回 `ErrHostKeyMismatch` 并提示清理命令
- 权限安全：拒绝加载权限超过 `0600` 的 SSH 私钥与配置文件，避免信息泄露
- 并发采集：使用信号量控制最大并发 SSH 连接数，UI 与采集通过 `tview.QueueUpdateDraw` 与 mutex 隔离
- 故障容错：连续失败 3 次标记为 Dead，检测到计数器回退（VPS 重启）时重置基准
- 可配置运行时长：达到 `max_refresh_time` 后自动优雅退出并输出报告
- 零外部守护进程：单二进制即可运行，配置文件采用 YAML

## 环境要求

- Go 1.25.0+
- Linux/macOS（依赖 `/proc` 文件系统读取远端数据，远端需为 Linux）
- 终端需支持 ANSI 颜色与备用屏幕（绝大多数现代终端默认可用）

## 快速开始

```bash
# 1. 拉取依赖
go mod download

# 2. 复制示例配置并按需修改
cp config.example.yaml config.yaml
chmod 600 config.yaml

# 3. 构建并运行
go build -o vps-monitor .
./vps-monitor config.yaml
```

也可指定任意路径作为第一个参数：

```bash
./vps-monitor /path/to/your-config.yaml
```

## 配置文件

完整字段说明请参考 [config.example.yaml](file:///Users/macm4/code/tools/vps监控/config.example.yaml)。

| 字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `ssh_key` | string | `~/.ssh/id_ed25519` | 全局默认 SSH 私钥路径 |
| `ssh_user` | string | `root` | 全局默认登录用户 |
| `connect_timeout` | int | `5` | SSH 连接超时（秒） |
| `command_timeout` | int | `10` | 远端命令执行超时（秒） |
| `refresh_interval` | int | `5` | 数据采集周期（秒） |
| `max_refresh_time` | int* | `60` | 最大运行时长（秒），`0` 表示无限 |
| `max_concurrency` | int | `20` | 最大并发 SSH 连接数 |
| `known_hosts_file` | string | `~/.ssh/known_hosts` | 主机指纹持久化文件 |
| `servers[].ssh_user` | string | - | 覆盖全局用户 |
| `servers[].ssh_key` | string | - | 覆盖全局密钥 |

`*` `max_refresh_time` 是 `*int` 类型，未设置时使用默认值 60，设置为 0 表示禁用自动退出。

## 交互按键

| 按键 | 功能 |
| --- | --- |
| `1` ~ `9` | 按对应列切换升降序排序 |
| `0` | 重置排序（恢复配置顺序） |
| `q` / `Esc` / `Ctrl+C` | 退出程序 |
| `SIGINT` / `SIGTERM` | 优雅退出 |

UI 刷新节拍固定为 1 秒，避免数据采集与渲染互相阻塞。

## 工作原理

1. **采集阶段**：每个 VPS 启动独立 goroutine，循环执行一次 SSH 会话
2. **远端命令**：在远端一次性输出 CPU、内存、磁盘、uptime、网络计数，以 `=X=` 标记分段
3. **解析阶段**：本地根据上一次的 CPU 采样与网络计数器计算差值，得到 CPU 占用率与实时网速
4. **状态机**：连续 3 次失败标记为 `Dead`，计数器回退时重置基准以避免负值
5. **渲染阶段**：UI goroutine 独立 ticker 触发 `QueueUpdateDraw`，与采集 goroutine 通过 mutex 通信

## 安全注意事项

- 程序**不会**回显私钥内容，但要求私钥与配置文件权限为 `0600`/`0700`
- 首次连接服务器会将其主机密钥写入 `known_hosts_file`；如果该文件**已存在同名条目**，连接会失败并提示 `host key mismatch (possible MITM)`
- 退出报告会给出口令指纹变更的服务器列表与对应的 `ssh-keygen -R` 清理命令，**请人工确认后再执行**
- 默认 `ClientVersion` 已设置为常规 OpenSSH 字符串，但建议在内网/高安全场景下额外配置 `known_hosts` 预置

## 退出报告

程序退出时会输出：

- 失败/离线服务器与其最后错误信息
- 主机密钥不匹配的服务器列表及 `ssh-keygen -R` 清理命令

## 依赖

- [github.com/gdamore/tcell/v2](https://github.com/gdamore/tcell) - 终端底层
- [github.com/rivo/tview](https://github.com/rivo/tview) - TUI 框架
- [golang.org/x/crypto/ssh](https://pkg.go.dev/golang.org/x/crypto/ssh) - SSH 客户端
- [gopkg.in/yaml.v3](https://github.com/go-yaml/yaml) - YAML 解析

## 常见问题

**Q: 运行后界面乱码/不刷新？**
A: 请确认终端支持 256 色与备用屏幕（tmux 需开启 `set -g terminal-overrides 'xterm-256color'`）。

**Q: 所有 VPS 一直显示 offline？**
A: 检查私钥权限（需 `chmod 600`）、`ssh_user` 是否正确，以及远端 `/proc` 文件系统是否可读。

**Q: 如何添加新的监控指标？**
A: 在 `remoteCmd` 末尾追加 `echo "=X="; <command>`，然后在 `parseSections` 后实现对应的解析函数。

## 许可

MIT
