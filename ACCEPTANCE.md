# 验收对照表

按「2026 MoonBit 黑客松」官方验收六条逐条对照。所有命令在仓库根目录执行。
工具链：moon 0.1.20261207 rc2 / moonc v0.10.x。仓库：
<https://github.com/biefeng-cpu/moondhcp> · mooncakes：
<https://mooncakes.io/docs/biefeng-cpu/moondhcp> · 当前版本 0.2.1。

## 官方验收标准逐条对照

| # | 验收要求 | 状态 | 证据 |
|---|---------|------|------|
| 1 | MoonBit 为主 | 通过 | 仓库实现代码 2148 行全部为 MoonBit（src/ pcap/ cmd/），无任何其他实现语言；`moon check` 0 错误 |
| 2 | 仓库公开、提交连续可追踪 | 通过 | public 仓库；17+ 个有效提交（2026-12-08 起，均在本期赛季内），每笔提交对应实际功能改动（codec→tests→CI→release→pcap→CLI→真实抓包回归），无空提交 |
| 3 | 能够运行（README + 可运行示例 + 必要测试） | 通过 | README 含安装（`moon add biefeng-cpu/moondhcp`）、Usage 示例、Teaching lab 逐字节实验、CLI 运行命令；`moon test` 32/32 全绿；CLI 实测 10 个官方真实语料文件（166 个 DHCP 报文，含 Wireshark 官方抓包）+ 5 个对抗语料全部正确，另附 67 标准端口真机互操作 7/7 与池耗尽压测 |
| 4 | 本期工作有效 | 通过 | 全部开发在本期赛季内完成：v0.1.0/v0.1.1 发布、pcap 解析包、CLI 检查器、option 50 类型化、字节序/截断容错修复均为本期实质新增 |
| 5 | 开源合规 | 通过 | MIT License（OSI 认可）；原创实现（依据 RFC 2131/2132 文本与 libpcap 格式规范，无移植来源），README「Provenance」节已声明 |
| 6 | AI 可解释 | 通过 | AI 辅助开发（README 已披露）；参赛者掌握核心设计并留档：docs/design.md 记录全部关键选型（字符串地址模型、Raw 保真、pcap 容错策略、native 目标边界、真实抓包发现 option 50 的过程） |

## 可复现验证命令

```bash
moon check                      # 0 errors
moon test --target native       # 32 tests, all pass
moon run cmd/moondhcp --target native -- dhcp_real.pcap   # 真实 Wireshark 抓包，完整 DORA 四帧
moon run cmd/moondhcp --target native -- sample.pcap      # 合成 Discover/Offer
moon run cmd/moondhcp --target native -- bench 200        # 性能基准（见下）
```

## 性能基准（`moondhcp bench`，native debug 构建）

| 指标 | 结果（200 样本） |
|------|------|
| encode→parse 往返（300 字节 Discover） | median 10 µs，约 10 万 ops/sec |
| 服务器完整派发（parse→分配→encode Offer，每轮新服务器） | median 62 µs，约 1.6 万 ops/sec |

## 67 标准端口真机实测（test/real_port67_test.py + stress_pool_test.py）

真实 UDP socket 打到特权端口 67（绑 0.0.0.0，期间收到真实 LAN DHCP 广播）：

| 场景 | 结果 |
|------|------|
| Discover→Offer（yiaddr=池首址，xid 回显） | PASS |
| Request(option50)→Ack | PASS |
| 双客户端递增分配 .100/.101 | PASS |
| 范围外 Request→NAK | PASS |
| Release→静默无回复 | PASS |
| 释放后重分配（拿到释放地址 .149） | PASS |
| 300 字节垃圾包后继续正常服务 | PASS |
| 池耗尽：50 地址打满，50 分配/10 静默，零崩溃 | PASS |
| 耗尽后已租约 MAC 再 Discover→租约稳定 | PASS |
| **守护进程在 ICMP reset（WSAECONNRESET）下存活** | PASS（实测暴露并修复：主循环逐包隔离网络错误） |

## 实测矩阵（本期验收重点）

| 输入 | 场景 | 结果 |
|------|------|------|
| dhcp_real.pcap | Wireshark 官方 2004 年真实抓包，完整 DORA | 4 帧全部正确解剖 |
| sample.pcap | 合成 Discover/Offer（教学样本） | 2 帧正确 |
| test_be.pcap | 大端字节序 pcap（BE writer） | 正确解析（修过 magic 映射 bug） |
| test_ns.pcap | 纳秒精度变体 | 正确解析（ts_frac=123456789） |
| test_dirty.pcap | ARP + 垃圾帧混入 | 非 IP/UDP 帧被跳过，2 个 DHCP Ack 正确找出 |
| test_trunc.pcap | 记录截断（incl_len 超出文件） | 钳位容错，不整体失败 |

### 官方真实语料回归集（captures/，均来自 wireshark/wireshark 官方测试库）

| 文件 | 内容 | 结果 |
|------|------|------|
| captures/dhcp_dora.pcap | 真实 DORA 四步 | 4 帧全对 |
| captures/dhcp-nanosecond.pcap | **真实**纳秒变体文件 | 4 帧全对（验证魔数修复） |
| captures/dhcp_coverage.pcap | Wireshark DHCP 覆盖率套件 | **152 帧全部解剖成功** |
| captures/dhcpv4_opt109/139/140(+empty/overflow) | RFC 选项边界用例（含溢出） | 全部解析，未知/越界选项走 Raw 保真 |
| dhcp_failover_coverage（未入库） | DHCP failover = TCP 647 端口 | 0 命中为正确行为（端口过滤器只收 UDP 67/68，已用 Python 逐帧核实端口分布） |
| dhcp.pcapng（未入库） | pcapng 新格式 | 明确拒绝并报 "not a pcap file (magic 0x0a0d0d0a)"，不误解析 |
| dhcp_null_data.pcap（未入库） | 非 Ethernet 链路类型 | 明确拒绝并报 "unsupported link type 252 (need Ethernet)" |

合计：10 个真实/官方文件、166 个 DHCP 报文，全部行为正确；每一条拒绝路径都有具体原因输出。

## 申报与实际交付对照（MoonCalc 案例教训：终点声明不设排除，超额交付如实列示）

申报书承诺范围：DHCP (RFC 2131/2132) 报文编解码库。实际交付：

| 增补 | — | 迷你 DHCP 服务器（async UDP 守护进程 + 纯逻辑分配器），真实 UDP socket 互操作 5/5 |

| 项 | 申报书原计划 | 实际交付 |
|----|------------|---------|
| 选项类型化 | 常用选项强类型 + Raw 保真 | 24 类强类型（新增 RequestedAddress 50），全量码点无损 round-trip |
| 错误模型 | Failure 细分为具名子错误 | 8 变体 typed suberror，全部有测试 |
| 测试 | round-trip、模糊测试 | 24 个测试：往返、字节扰动 fuzz、边界、官方语料回归 |
| 发布 | mooncakes.io 发布 | 0.1.0 与 0.1.1 已发布 |
| 增补（申报书未写，属超额交付） | — | pcap 抓包解析包（4 魔数变体、脏帧容错、截断钳位）、CLI 解剖器、真实抓包验证集、迷你 DHCP 服务器（进行中） |

终点口径：对 RFC 2131 线格式逐字段完整符合；RFC 2132 选项区全码点无损覆盖（常用选项类型化，其余以 Raw 保留可往返）。未实现成类型化的标准选项作为公开缺口列在 docs/design.md 路线图中，不从验收范围移出。

测试期间发现并修复的缺陷（体现开发与验证闭环）：

1. pcap magic 映射错误：BE/纳秒变体的四种魔数判读规则写反且有一处笔误 → 四变体回归测试锁定
2. 截断记录整体拒绝 → 改为钳位容错
3. 真实抓包暴露 option 50（RequestedIPAddress）缺失 → 类型化 + 往返测试
4. `hex_u32` dump 格式化 bug（nibble 误作字节输出 16 位）→ 修复
5. `build_dhcp` 不自动补 End（合成抓包校验抓到的真 bug）→ 已修复并有测试

## 季度评选对照（评分四维）

| 维度 | 自评依据 |
|------|---------|
| 工程深度与实现强度 | 三层交付：协议 codec（24 类选项/typed 错误）+ pcap 解析（4 魔数变体容错）+ 可运行 CLI；真实抓包端到端验证 |
| 技术贡献与攻关 | RFC 逐字段的 MoonBit 原生建模（suberror typed errors、struct 模式匹配选项表）；字节序/截断/脏帧的边界处理有明确取舍记录（design.md） |
| 生态增量 | mooncakes 可安装；填补 MoonBit 生态「教学级 DHCP 协议库 + 抓包工具」缺口（注册表无同类）；后续迷你服务器可直接复用 |
| 开发与验证能力 | 24 测试含往返/fuzz/边界；实测矩阵 6 场景；缺陷全部由测试或真实数据先暴露、后修复、再回归锁定 |
