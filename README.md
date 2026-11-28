# smokeping-slave-go

一个使用 **Go** 编写的轻量级、单文件 **SmokePing Slave** 客户端（兼容 SmokePing Master Protocol v2）。内置原生探测引擎与 Perl `Data::Dumper` 配置解析器，无需在节点上安装 Perl、`fping`、`curl`、`tcpping` 或 `dig` 等外部依赖，单二进制文件即可部署运行。

## ✨ 核心特性

* **零外部依赖，原生探测**：内置 ICMP (IPv4/IPv6)、TCP、HTTP(S)/Curl 与 DNS 探针，告别繁琐的环境配置。
* **高性能与平滑调度**：
  * **ICMP 多路复用**：IPv4/IPv6 各自共享单 Socket 并发收发，自动支持 Raw Socket（特权）与 UDP Ping（非特权）降级模式。
  * **任务打散启动**：按任务总数与周期 `step` 自动均分初始延迟，避免大量探测目标同时触发导致瞬时流量洪峰。
  * **Fork 资源隔离**：Curl 探针为每个 `fork` 分配独立的无长连接 `http.Client`，确保测得完整的 DNS + TCP + TLS 真实延迟。
* **断网容灾与离线缓存**：
  * 自动缓存 Master 下发的配置与未成功上报的探测数据（原子写盘）。
  * Master 故障恢复后按批次（`-flush-batch`）从最旧数据开始异步补发，不阻塞正常探测。
  * 内置 HTTP Keep-Alive 断连检测与自动重试机制。
* **Slave 私有参数覆盖**：支持在 Master 的 `extraargs` 中通过 `@<slave>:key=value` 语法为特定节点定制覆盖参数。

## 🔌 支持的探针类型

客户端会自动根据 Master 下发的 Probe 配置识别探测模式：

| Master Probe 类型 | 内部模式 | 说明与支持特性 |
| :--- | :--- | :--- |
| `FPing` / `FPing6` | `icmp` | 原生 ICMPv4/ICMPv6 探测；自动按目标/探针名识别 IPv6；内置 1 分钟域名解析缓存。 |
| `TCPPing` | `tcp` | 原生 TCP 建连耗时测量，默认端口 `80`（可通过 `port` 或 `-tcp-port` 指定）。 |
| `Curl` | `curl` | 原生 HTTP(S) GET 测速，禁用 Keep-Alive；支持 `urlformat`、`proxy`、`insecure_ssl`、`follow_redirects`，以及 `extraargs` 中的 `-x`/`--proxy`、`--socks5`/`--socks5h`、`-U`、`-k`、`-L`。 |
| `DNS` / `AnotherDNS` | `dns` | 原生极简 UDP DNS (A 记录) 查询，每次请求生成独立 TXID 并进行响应包校验。 |

## 🚀 编译与运行

### 环境要求

* Go 1.21+

### 编译

```bash
go mod init smokeping-slave
go get golang.org/x/net
go build -ldflags="-s -w" -o smokeping-slave slave.go
```

### 快速启动

```bash
./smokeping-slave \
  -master-url "http://your-master/smokeping/smokeping.cgi" \
  -slave "node-hk-01" \
  -secret-file "/etc/smokeping/secret.txt" \
  -log
```

> **提示**：
> * **ICMP 权限**：若使用 ICMP 探测，建议以 `root` 运行、授予可执行文件 `CAP_NET_RAW` 权限（`setcap cap_net_raw+ep ./smokeping-slave`），或在 Linux 上配置 `net.ipv4.ping_group_range` 以启用非特权 UDP ICMP 模式。
> * **配置热更新与守护**：当 Master 配置发生变更时，程序会输出日志提示重启生效；推荐配合 `systemd` 运行以实现进程守护与自动拉起。

## ⚙️ 命令行参数

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-master-url` | *(必填)* | SmokePing Master CGI 地址（如 `http://master/smokeping.cgi`） |
| `-slave` | *(必填)* | 当前节点在 Master 中配置的 Slave 名称 |
| `-secret` | *(二选一)* | 与 Master 共享的 HMAC-MD5 密钥 |
| `-secret-file` | *(二选一)* | 仅包含共享密钥的文本文件路径 |
| `-timeout` | `2s` | 默认单次探测超时时间 |
| `-interval` | `0` | 强制覆盖所有目标的探测周期（`0` 表示遵循 Master 的 `step` 配置） |
| `-flush-interval` | `30s` | 向 Master 批量上报数据的间隔 |
| `-flush-timeout` | `10s` | 单次向 Master 提交数据的 HTTP 超时时间 |
| `-flush-batch` | `1000` | 每次上报请求最多包含的结果行数（用于断网恢复后分批补传） |
| `-cache-enable` | `true` | 是否将配置与待发送数据持久化到磁盘缓存 |
| `-cache-dir` | `/etc/gfw/slave/` | 离线配置与数据缓存存放目录 |
| `-cache-max-lines` | `20000` | 内存与磁盘最多保留的待发送结果行数（超出自动丢弃最旧数据） |
| `-retry-interval` | `5s` | 启动时拉取 Master 配置失败的重试间隔 |
| `-tcp-port` | `80` | TCP 探针默认端口 |
| `-curl-url` | `http://%host%/` | Curl 探针默认 URL 模板 |
| `-curl-proxy` | `""` | Curl 探针默认代理（支持 `http` / `https` / `socks5` / `socks5h`） |
| `-dns-name` | `example.com` | DNS 探针默认查询域名 |
| `-once` | `false` | 所有目标仅执行一轮探测，上报后退出 |
| `-dry` | `false` | 演习模式：仅将探测结果打印到标准输出，不上报也不写缓存 |
| `-log` | `false` | 开启上报成功的详细日志输出 |

## 🎯 Slave 私有参数覆盖

在 Master 的目标配置中，可以在 `extraargs` 内使用如下语法为特定 Slave 单独覆盖参数：

```text
@<slave名称>:key=value&key2=value2
```

* 仅名称匹配的 Slave 会应用对应参数，所有 `@` 开头的私有参数都会自动从最终的 `extraargs` 中剔除。
* 参数值支持百分比转义（如空格写 `%20`，`&` 写 `%26`），保留 `%host%` 等 SmokePing 占位符不被破坏。
* `key` 为 `extraargs` 时会追加到原有参数末尾；其它键（如 `host`、`server`、`proxy`、`timeout`、`pings` 等）会直接覆盖原值。

**示例**（仅为 `node-jp` 指定 SOCKS5 代理和更长超时，为 `node-us` 替换 DNS 服务器）：

```text
extraargs = @node-jp:proxy=socks5h://127.0.0.1:1080&timeout=5 @node-us:server=1.1.1.1
```