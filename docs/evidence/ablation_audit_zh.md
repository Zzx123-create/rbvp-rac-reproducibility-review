# 五项消融及暴露窗口性质

基准 adaptive_pop_dual。设置集中在 H/src/ssi_rac/variants.py:14–28、87–123，H 为 D:/lab/SSI_RAC_V4.1。主对照 combined/attack_results.csv、attack_summary.csv 和 raw_metrics.csv。保留的机制以下表及原组件检查为准。

| 消融 | 实际改动 | 对应真实结果 | 仍保留 |
|---|---|---|---|
| A1 abl_no_context_binding | 仅证明 nonce 脱去完整上下文、pid、会话公钥和版本输入，保留基础挑战并用独立标签 | epk_substitution_and_resign 150/150 接受，完整 0/150。A1 历史共有 1,650 条、11 类 | 原生 CL/非撤销、预期上下文、外层 RBVP 会话验签、RAC PoP、状态检查。 |
| A2 abl_no_pop | 关闭 RAC 的会话 PoP 绑定，令牌标记 bearer-rac | stolen_token_new_request 150/150 接受，完整 0/150；总 1,500 条 | 首次 RBVP 仍有完整 nonce/会话 PoP，PDP 令牌签名、TTL 和受众/范围/请求状态检查。 |
| A3 abl_fixed_ttl | 授权 TTL 换为固定 60 s | 总 1,500 条，0 意外接受。未证明新的攻击接收；差异由暴露计算呈现 | 风险等级、scope、持续风险通知、PoP、版本联动和 TTL 到期检查。非整个方案关闭风险。 |
| A4 abl_no_vc_rac_link | 移除 RAC 的注册表依赖强制，不停用 VC 原生撤销 | old_token_after_vc_hard_revoke 150/150 接受，完整 0/150；总 1,500 条 | 新 RBVP 的非撤销校验、PoP、TTL、软撤销及状态序号。 |
| A5 abl_no_state_sequence | 不强制 RAC 状态通告的序号递增 | signed_state_rollback 150/150 接受，完整 0/150；总 1,650 条 | PDP 通告签名、通告 nonce 去重、RAC 签名、PoP、TTL 和 VC 版本。 |

每个原消融本地性能配置 N=1、10、50，各 5 轮 ×（5 预热 +30 正式），即每变体 450 条正式会话，按指标在 CSV 重复列出。分析勿将同一会话的多个指标行相加作为样本。四个内部基线中的 bearer_fixed、pop_fixed 同时改变其他开关，不能当成 A2 或 A3 的单变量实验。A1 历史中仅专门测试 EPK 替换隔离证明转录，不推断 A1 的每一种复用情形均成功。

A3 与二次幂 TTL 兼容。H 与固定副本 risk.py 同哈希，原完整方案使用 Tmin=5、Tmax=60、β=2。H/src/ssi_rac/experiments.py:738–884 和 simulation.py:116 起的 exposure_simulation 是虚拟时间计算：默认事件在签发后 5 s，监测间隔 1000 ms、请求探针间隔 100 ms，四个初始风险值 × 两个送达条件，三方案各配置 150 条。以初始 0.10、通知不可用为例，完整与 A3 模型值分别 **45.1 s 与 55.1 s**；这两值包含模拟探针量化，不能当现场实测。P4 使用真实消息与请求，未重复运行 A3 作为实网对照。
