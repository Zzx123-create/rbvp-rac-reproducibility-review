# 21 类负向测试历史证据核查

**核实 21 类、每类 150 次、完整方案 0/3,150 接受。** H 指 D:/lab/SSI_RAC_V4.1。主证据为 H/results_repeated_paper 下 5 个 run 目录的 attack_results.csv、各 environment.json、configs/paper_run_01…05.json，以及 combined/attack_results.csv 与 attack_summary.csv。五轮 run_id 不同，配置种子分别为 20260712、20260810、20260907、20261005、20261102。每轮每类 30 次，脚本的攻击循环直接记录所有重复，没有另设负测预热。每类变体、测试能力、检查位置和真实拒绝原因另见 negative_test_taxonomy.csv。

- 五个上游结果 CSV 各有 2,820 行，合计 **14,100** 行；包含完整方案、内部基线和五个消融。脚本按 run_id、seed、scheme、attack、原 repetition 去重。combined 的 repetition 带 campaign 偏移，使用 original_repetition 还原后逐项（含 verdict、expected 和 reason）与上游多重集相等。完整组 3,150 行全有理由，无缺报、跳过或意外接受。负测汇总中其余方案的预期接受仍保留。
- 运行时期记录 source_package_version=4.1.0 和 H/src/ssi_rac/experiments.py。H 当前源码与原 72 文件清单中的 core / access_control / anoncreds_system / risk / variants 哈希一致。H 的 experiments.py、analyze.py 整文件因 ToN_IoT 扩展而有差异；静态解析确认 attack_benchmark、_record_attack、_substituted_rbvp 的函数 AST 相同。历史 environment 未包含当时源码哈希或 Git 提交，现有哈希标识目前审计的副本。
- 预期结果和评价接口来自 H/src/ssi_rac/experiments.py:1443–1465、1500–2204。不是 3,150 个都到达 PEP。Verifier 拒绝重放、跨转录、披露篡改与撤销证明，RM 状态接收器拦截签名更新和时间戳回滚，PEP 拦截 RAC、请求及软状态相关负测。正文及摘要应统一称“在相关验证点没有接受预定义负测试例”。
- 负测中同一轮共用环境和测试夹具。过期、速率用受控 now；policy_context_substitution 给验证器预设修改后的 expected_context，用以单独检验 CL proof request 绑定，未模拟生产 Verifier 自行接受不可信策略。revealed_raw_tamper 的 9 种 reason 是先选中的披露 referent 不同，汇总仍是一类 150 条。非撤销与版本检查的对象不同，区分撤销 VC 的新 RBVP、旧注册表下的旧 RBVP 和旧 RAC。
- P2 的 6 个回归、P4 和 P5 的后续拒绝证据单列。此 0/3150 是单机原型在预定义输入与当时配置下的实现一致性结果。不能据此断言形式化安全、覆盖其他输入、恶意 Holder 碰撞、跨 PEP 回滚、设备钱包复制或工业部署。未重跑上述测试。
