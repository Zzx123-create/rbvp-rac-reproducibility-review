# RBVP-RAC 树莓派第二阶段本地性能实验报告

**状态：通过并完成。** 运行对象为阶段一中逐文件校验一致的原论文 V4.1.0。Pi 通过真实 AnonCreds CL 证明及非撤销证明、真实 Ed25519 和原始 PDP/PEP 完成路径。测量范围为单 Pi 本地处理，未包含 TLS、实际网络、远程注册表同步、外部传感器 I/O 或风险检测器执行。下表中的本地收益只适用于明确的工作负载与边界。

## 设备、环境与完整性

板卡 Raspberry Pi 4 Model B Rev 1.5，系统架构 aarch64。Python 3.11.2，AnonCreds 0.2.3，Cryptography 46.0.3。原 `paper.json` SHA-256 为 `8c194589bf2c786a9028d54e27ef0b208320ab3453a256d4434cc4942e172147`，原文件清单 SHA-256 为 `6fc808b8005163d9f7b0d20add935178f698c8ae2d6dbba71cb33161365036f2`。机器、时钟、存储和依赖的实际快照见 `pi_phase2_environment.json`。未关闭后台服务，预检发现 VS Code 相关进程，`pi_preflight.txt` 保留快照。逐轮和逐次资源采样见 `pi_resource_usage.csv`。

盘空间守卫为 64 MiB，可用空间低于该值时终止，保留原文件。环境快照内有内存、Swap、各核频率和降频标志。当前记录的最低可用盘空间 171.3 MiB，温度范围 55.0–68.2 °C，进程高水位 RSS 最大 40.98 MiB。结束降频读数 `throttled=0x0`。RSS 是各工作进程从启动至采样时的累积峰值，包含凭证准备，不代表各操作独占内存。

## 功能与计时边界

回归结果：reject_mismatched_context（通过）、reject_wrong_pop（通过）、replay_positive_control（通过）、reject_repeated_request（通过）、require_reauth_after_real_expiry（通过）、require_reauth_on_new_registry_version（通过）。过期测试等待真实时钟跨过已签发 RAC 的到期时刻。旧注册表版本测试在隔离凭证环境真实撤销一个控制 Holder，并检查另一个 Holder 旧 RAC 的保守重认证结果。回归单独运行，不混入正式样本。

两个 Holder 的凭证基础设施按原组件实验配置建立，使用 Holder 0 完成测试。三类 VC（ID、Cap、Sta）均含相同数量的模式属性，各披露 2、4、3 项，共 9 项。注册表容量 1000，延续原实验的 3 个注册表及非撤销验证。固定初始风险 1000 bp 与原组件和会话基线相同。历史风险项的论文系数 α=0.4，代码的当前观测系数为 `eta=0.6`。阈值 0.30、0.60、0.80。授权 TTL 使用 Tmin=5 s、Tmax=60 s、β=2 的二次幂函数与系统真实时钟。

- E1 计时边界对应原 `component_benchmark()`。生成挑战和构建 PDP、设备会话及 PEP 均在相应单操作计时之外。原调用、非撤销证明、签名和默认请求正文保持一致。
- E2 仅改变每张 VC 的模式属性数，三张证书分别共 24、48、96、192、360 项。8 属性档复用同一批 E1 原始观察，其他档单独实际测量。源数据逐字段相等核对的 E1 关联行与 E2 复用行分别为 350、350。
- E3 复用原会话边界，包含本地序列化、认证、授权及同样的内存测试资源读取。基线每次做完整 RBVP，所提方案首次凭 PDP 决策读取并签 RAC，随后由 PEP 核查真实令牌与 PoP 后读取。收到过期或版本变更重认证要求时，走真实 RBVP、签发和门控重试，并记录续期；一次访问最多重试一次。成功会话必须完成同样的 N 次受保护读取。任何失败保留，并单独计入失败率。

离线阶段另行计时。初始化总计包含注册表子项。注册表子项是原三个 `RevocationRegistryDefinition.create` 和三个 `RevocationStatusList.create` 调用时间之和，和初始化总计重叠。凭证签发以原 `issue_holders(2)` 单独计时。下表汇总不同配置的完成记录，仅用于定位准备开销。按属性的精确分组保留在 CSV。

| 离线计时项 | 观测数 | 平均墙钟 ms |
|---|---:|---:|
| `crypto_environment_init_including_registry` | 30 | 56939.364 |
| `registry_init_create_calls_subset` | 30 | 5416.081 |
| `credential_issuance_2_holders` | 30 | 10360.860 |

## 采集结果与统计

每个配置五个独立轮次（新进程和新签凭证），轮内预热 5 次、正式 30 次。保留所有预热、失败、跳过与错误。正式描述性统计仅用成功样本，SD 用样本标准差。P95 采用 nearest-rank `x[ceil(0.95 n)]`（一基索引）。均值的 95% CI 以五个轮次为重采样单位，枚举相同概率的 5⁵=3125 种有放回抽样，取线性插值的 2.5% 与 97.5% 分位。E3 收益对成功的相同轮次和迭代配对，并在重采样时保留配对；仅五轮完全时给 CI。五轮提供的区间仍可能不稳定。预热或数据不完整的分组不用于论文结论。

| 实验 | 完整分组 | 正式成功行 | 失败行 | 跳过行 |
|---|---:|---:|---:|---:|
| E1 | 5/5 | 750 | 0 | 0 |
| E2 | 10/10 | 1500 | 0 | 0 |
| E3 | 10/10 | 1500 | 0 | 0 |

组件表 `pi_component_performance_table.md`，属性图 `pi_attribute_scaling.pdf`，会话图 `pi_session_latency.pdf`。两图另有 SVG。误差线为按轮重采样的均值 95% CI。会话图沿用原稿的线性双面板格式：左侧为两种实测方案的全量级对比，右侧放大 RBVP-RAC 曲线。两种方案保留原稿使用的线型、颜色和点型。

| 会话总访问数 | 配对成功会话 | 完整 RBVP 总时延 ms | RBVP-RAC 总时延 ms | 本地降幅 % | 95% CI % |
|---:|---:|---:|---:|---:|---:|
| 1 | 150 | 1044.210 | 1039.576 | 0.44 | 0.42 至 0.46 |
| 5 | 150 | 5220.368 | 1043.843 | 80.00 | 80.00 至 80.01 |
| 10 | 150 | 10439.938 | 1049.296 | 89.95 | 89.95 至 89.95 |
| 20 | 150 | 20879.426 | 1059.874 | 94.92 | 94.92 至 94.93 |
| 50 | 150 | 52192.635 | 1091.935 | 97.91 | 97.90 至 97.91 |

异常审计以原始 CSV 的 `status`、`error` 字段和 `pi_execution.log` 为准。看到完整标签前，不将当前结果写为已完成的论文正式实验。第二阶段结束时停止，不启动端到端、暴露窗口或集中重认证测量。

## Section 6.2.4 可用英文表述

> We evaluated local authorization on a Raspberry Pi 4 Model B using the unchanged RBVP-RAC prototype, AnonCreds 0.2.3 and Cryptography 46.0.3. Each configuration comprised five independently initialized rounds, with five warm-up trials and 30 measured trials per round. With eight schema attributes per credential and nine disclosed attributes across the three credentials, mean RBVP generation and verification took 524.06 and 513.43 ms, respectively. Mean RAC request generation and verification took 0.212 and 0.871 ms. For 50 protected reads, mean complete-session latency was 52192.64 ms for full RBVP per access and 1091.93 ms for RBVP-RAC, corresponding to a 97.91% reduction under this local workload. All timing values exclude TLS, network transit and remote registry synchronization. The confidence intervals account for repeated observations within an experimental round by resampling entire rounds.
