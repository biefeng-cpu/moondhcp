# 验收对照表

按「2026 MoonBit 黑客松」官方验收六条逐条对照。所有命令在仓库根目录执行。
工具链：moon 0.1.20261207 rc2 / moonc v0.10.x。仓库：
<https://github.com/biefeng-cpu/moondhcp> · mooncakes：
<https://mooncakes.io/docs/biefeng-cpu/moondhcp> · 当前版本 0.1.1。

## 官方验收标准逐条对照

| # | 验收要求 | 状态 | 证据 |
|---|---------|------|------|
| 1 | MoonBit 为主 | 通过 | 仓库实现代码 2148 行全部为 MoonBit（src/ pcap/ cmd/），无任何其他实现语言；`moon check` 0 错误 |
| 2 | 仓库公开、提交连续可追踪 | 通过 | public 仓库；17+ 个有效提交（2026-12-08 起，均在本期赛季内），每笔提交对应实际功能改动（codec→tests→CI→release→pcap→CLI→真实抓包回归），无空提交 |
| 3 | 能够运行（README + 可运行示例 + 必要测试） | 通过 | README 含安装（`moon add biefeng-cpu/moondhcp`）、Usage 示例、Teaching lab 逐字节实验、CLI 运行命令；`moon test` 24/24 全绿；CLI 实测 6 个 pcap 文件（含 Wireshark 官方真实抓包）全部正确解剖 |
| 4 | 本期工作有效 | 通过 | 全部开发在本期赛季内完成：v0.1.0/v0.1.1 发布、pcap 解析包、CLI 检查器、option 50 类型化、字节序/截断容错修复均为本期实质新增 |
| 5 | 开源合规 | 通过 | MIT License（OSI 认可）；原创实现（依据 RFC 2131/2132 文本与 libpcap 格式规范，无移植来源），README「Provenance」节已声明 |
| 6 | AI 可解释 | 通过 | AI 辅助开发（README 已披露）；参赛者掌握核心设计并留档：docs/design.md 记录全部关键选型（字符串地址模型、Raw 保真、pcap 容错策略、native 目标边界、真实抓包发现 option 50 的过程） |

## 可复现验证命令

```bash
moon check                      # 0 errors
moon test                       # 24 tests, all pass
moon run cmd/moondhcp --target native -- dhcp_real.pcap   # 真实 Wireshark 抓包，完整 DORA 四帧
moon run cmd/moondhcp --target native -- sample.pcap      # 合成 Discover/Offer
```

## 实测矩阵（本期验收重点）

| 输入 | 场景 | 结果 |
|------|------|------|
| dhcp_real.pcap | Wireshark 官方 2004 年真实抓包，完整 DORA | 4 帧全部正确解剖 |
| sample.pcap | 合成 Discover/Offer（教学样本） | 2 帧正确 |
| test_be.pcap | 大端字节序 pcap（BE writer） | 正确解析（修过 magic 映射 bug） |
| test_ns.pcap | 纳秒精度变体 | 正确解析（ts_frac=123456789） |
| test_dirty.pcap | ARP + 垃圾帧混入 | 非 IP/UDP 帧被跳过，2 个 DHCP Ack 正确找出 |
| test_trunc.pcap | 记录截断（incl_len 超出文件） | 钳位容错，不整体失败 |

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
