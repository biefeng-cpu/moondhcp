# CHANGELOG — 增量交付与改进记录

本文件记录超出申报书原计划的增补交付、缺陷发现与修复闭环。
申报书承诺范围与实际交付的逐条对照见 [ACCEPTANCE.md](../ACCEPTANCE.md)。

## 0.2.3

- 新体验优化：Op / MsgType 手动实现 Show trait（`println("\{msg.op}")`
  直接输出 `BootRequest` 等人话；此前用户打印字段会编译报错），
  附 Show 渲染测试
- 工具链升级 moonc v1.0.0-rc3（2026-12 月赛验收最低版本要求），
  全量回归 33/33 全绿；CI 增加显式 native build 步骤

## 0.2.2

- 文档版本同步：README latest 标注 0.2.1；ACCEPTANCE.md 当前版本
  0.1.1 → 0.2.1，"24/24 测试" 更新为 32/32 + 官方语料/真机实测描述
- README 修正 "captures/ directory" 笔误（漏写目录名）
- bench 包并入 cmd/moondhcp（消除自引用 lint）

## 0.2.1

- README 修正消费者导入指引：模块根无源文件，需导入
  `biefeng-cpu/moondhcp/src` 子包（别名 @src），并附 moon.pkg
  示例；发布版本号说明更新为 0.2.0

## 0.2.0

- 新增迷你 DHCP 服务器：`server/` 纯逻辑分配器（Discover→Offer、
  Request→Ack、范围外 NAK、Release/Decline 释放语义）+ `cmd/moondhcpd`
  async UDP 守护进程；Python 独立客户端真机互操作 5/5
- 新增性能基准：`bench/` 包 + `moondhcp bench` 子命令
  （往返 ~10 万 ops/sec，服务器派发 ~1.6 万 ops/sec，native debug）
- 67 标准端口真机实测 7/7；修复 Windows UDP ICMP reset（WSAECONNRESET）
  导致守护进程退出的缺陷（主循环逐包隔离网络错误）
- 池耗尽压测：50 地址打满零崩溃、释放后重分配验证通过
- 编译警告 98 → 1 条（弃用 API 清理）

### 67 标准端口真机实测 + 守护进程存活修复（重要缺陷闭环）

- 上 67 特权端口（真实 DHCP 端口，绑 0.0.0.0）做端到端 DORA 套件
  **7/7 通过**：Discover→Offer、Request→Ack、双客户端、
  范围外 NAK、Release 静默、释放后重分配、垃圾包后存活
- **实测暴露真缺陷并修复**：Windows UDP 套接字收到 ICMP 不可达后，
  后续 `recv` 抛 WSAECONNRESET——67 端口在真实网络上必然遇到
  （日志可见真实 LAN DHCP 广播 `0.0.0.0:68` 打进来），守护进程
  第一次压测即死亡。修复：主循环对 recv/send 网络错误逐包隔离、
  打日志继续服务。修复后压测 + 重跑全套均存活
- **池耗尽压测 ALL PASS**：50 地址池打满（50 分配/10 静默拒绝、
  零崩溃）、已租约 MAC 稳定、释放后新客户端拿到释放地址(.149)
- 配套说明：两个套件需各自在干净池上跑（50 地址池会被前一套件
  占满，耗尽静默是正确语义而非缺陷）

### 性能基准（bench 包，design.md 路线图收尾）

- 新增 `bench/` 包 + `moondhcp bench [samples]` 子命令：
  编解码往返（build→parse，300 字节 Discover 报文）与服务器
  完整派发（parse→分配→encode Offer，每轮新服务器）
- native debug 实测（200 样本）：往返 median 10us（~10 万 ops/s）、
  服务器派发 median 62us（~1.6 万 ops/s）
- 测试期间发现并规避：core `@bench.Summary` 为不透明类型
  （字段不可外读）→ 改用公开的 `monotonic_clock_*` 自行采样取中位数

### 对抗性边界补充实测（captures/adversarial/）

- 零长度记录 + 有效帧：跳过空记录，Inform 正确解析
- sname/file 字段置值（Release + 服务器标识）：字符串字段显示正确
- 全 0xFF 垃圾帧体：非 IP 帧被跳过
- 长度为 0 的选项（Hostname ""）：优雅处理，无消息类型时报
  "DHCP (no message type)"
- 空文件：拒绝并报 "pcap header" 过短

### 迷你 DHCP 服务器（moondhcpd，增补交付）

- `server/` 包：纯逻辑分配器（MAC→IP 租约池、Discover→Offer、
  Request→Ack、范围外 Nak、Release/Decline 释放），全部单元测试
- `cmd/moondhcpd`：MoonBit async UDP 守护进程（UdpServer，可配
  --port/--server-id/--start-offset/--size/--lease）
- **真机互操作实测**：真实 UDP socket 端到端，Python 独立客户端
  5/5 通过——Discover→Offer(yiaddr=池首址,xid回显)、Request→Ack、
  双客户端递增分配(100/101)、Release 无回复语义、释放后重分配
- 测试期间修复：pool 基址少移位一个八位组（192.168.10.100 算成
  0.193.12.10）、Iter.length() 耗尽迭代器导致 ip_u32 恒 0、
  Map 迭代中途 return 触发 native fail-fast

## 0.1.1 之后（本期赛季内增补）

### pcap 抓包解析包 + CLI 解剖器（申报书未列，属增补交付）

- `pcap/`：libpcap 文件解析，Ethernet/IPv4/UDP/BOOTP 解链，DHCP 端口过滤
- `cmd/moondhcp`：native CLI，Wireshark 风格逐帧解剖输出
- 公开 API：`parse_pcap` / `extract_udp` / `extract_dhcp` /
  `extract_dhcp_with_time` / `decode_frame`

### 缺陷发现与修复闭环（全部由真实数据先暴露）

1. **pcap 魔数映射错误**：BE/纳秒四种魔数判读规则写反且一处笔误
   （us-BE 应为 0xd4c3b2a1）→ 大端/纳秒回归测试锁定
2. **截断记录整体拒绝**：抓包截断时整个文件报错 → 改为钳位容错
3. **option 50 缺失**：真实 Wireshark 抓包里高频出现
   RequestedIPAddress，此前只显示 Raw → 类型化 + 往返测试
4. **`hex_u32` 格式化 bug**：dump 输出 xid 变 16 位（nibble 误作字节）
   → 修复
5. **`build_dhcp` 不自动补 End**：合成抓包校验发现 → 已修复并有测试
6. **CLI 错误信息丢失**：pcap 层错误向外抛只剩错误名 → 现在输出具体
   原因（如 "unsupported link type 252 (need Ethernet)"）

### 真实语料实测（captures/，源自 wireshark/wireshark 官方测试库）

- 真实 DORA、真实纳秒变体、DHCP 覆盖率套件（152 帧）、
  RFC 选项边界用例 opt109/139/140（含 empty/overflow）
- 合计 10 文件 / 166 个 DHCP 报文全部正确；对抗性用例
  （BE/脏帧/截断/pcapng/非以太链路）行为全部符合预期

### 对抗性边界补充实测（captures/adversarial/）

- 零长度记录 + 有效帧：跳过空记录，Inform 正确解析
- sname/file 字段置值（Release + 服务器标识）：字符串字段显示正确
- 全 0xFF 垃圾帧体：非 IP 帧被跳过
- 长度为 0 的选项（Hostname ""）：优雅处理，无消息类型时报
  "DHCP (no message type)"
- 空文件：拒绝并报 "pcap header" 过短

### 迷你 DHCP 服务器（moondhcpd，增补交付）

- `server/` 包：纯逻辑分配器（MAC→IP 租约池、Discover→Offer、
  Request→Ack、范围外 Nak、Release/Decline 释放），全部单元测试
- `cmd/moondhcpd`：MoonBit async UDP 守护进程（UdpServer，可配
  --port/--server-id/--start-offset/--size/--lease）
- **真机互操作实测**：真实 UDP socket 端到端，Python 独立客户端
  5/5 通过——Discover→Offer(yiaddr=池首址,xid回显)、Request→Ack、
  双客户端递增分配(100/101)、Release 无回复语义、释放后重分配
- 测试期间修复：pool 基址少移位一个八位组（192.168.10.100 算成
  0.193.12.10）、Iter.length() 耗尽迭代器导致 ip_u32 恒 0、
  Map 迭代中途 return 触发 native fail-fast

## 0.1.1

- mooncakes.io 正式发布
- derive(Show) → derive(Debug)（CI 弃用告警）
- CI 移除 fmt 硬闸（工具链版本漂移），保留 moon check + moon test

## 0.1.0

- 首次发布：RFC 2131 线格式编解码、magic cookie 校验、
  typed 错误、16 个测试、GitHub Actions CI
