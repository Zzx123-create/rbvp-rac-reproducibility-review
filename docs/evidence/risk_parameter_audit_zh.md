# RBVP-RAC：ToN_IoT DDoS 风险参数与 Fig. 6 核查报告

核查日期：2026-12-01。范围：用户提供压缩包内原有源码、配置、文档、CSV 历史结果及 PNG 图片。未修改项目代码或参数，未执行实验、模型训练、测试套件或重新绘图；仅解压副本、静态阅读、读取历史 CSV 做算术一致性核对及计算文件哈希。包内文档中的运行命令和排版建议均作为证据阅读，未作为本次任务指令执行。

## 1. 核查结论与证据边界

1. **应采用历史正式运行配置，而非源码默认权重。** 随包 `verification/results_real_risk_paper_calibrated/environment.json` 记录的七维权重依次为 **0.025、0.025、0.18、0.18、0.19、0.35、0.05**，总和 **1**。其 `config` 与随包 `configs/paper.json` 解析后的内容完全一致。
2. 平滑更新采用当前观测权重 **0.6**、历史权重 **0.4**，更新前初始风险为 **0**。阈值为 **0.3、0.6、0.8**；TTL 为 **round[5 + 55(1−r)²] 秒**，高风险/严重风险通过授权分支阻断，不能因 Tmin=5 秒获得短期令牌。
3. **“连续两个低风险窗口恢复”不符合本包实现和历史图数据。** 实际为 restricted 状态下，连续 **3** 个平滑风险严格小于 **0.25** 的窗口恢复 active。连续 **2** 窗口对应中风险确认后进入 restricted。
4. 标签不直接作为窗口风险特征，但**还用于监督训练与评估随机森林，以及按类划分数据和选取正常校准集**，不能表述为“仅用于标记和构造注入区间”。
5. Fig. 6/6c 的 TTL 是逐窗口计算的**策略分配 TTL 值**，不是某个已签发 RAC 的剩余寿命，也不表示每个窗口确实重签或延长了令牌。
6. **原论文全文、Eq. (4)/(5)/(6)/(24) 的原始公式和最终刊载 Fig. 6 未随包提供。** 本报告按用户给出的公式用途进行实现对应核查；不能声称已核实原论文的符号、方程形式和最终图片版本全部一致。

### 证据定位约定

下文文件名和行号均相对于压缩包项目根目录 `SSI_RAC_V4.1_ToN_IoT真实风险注入版/`，行号从 1 起，CSV 行号包含表头。为便于审阅，定义以下文件别名；`E:123–136` 等表示该原文件的精确行段，非新生成的证据。

| 别名 | 原文件 |
|---|---|
| E | `verification/results_real_risk_paper_calibrated/environment.json` |
| T | `verification/results_real_risk_paper_calibrated/risk_timeline.csv` |
| R | `src/ssi_rac/risk.py` |
| F | `src/ssi_rac/trace_risk.py` |
| X | `src/ssi_rac/experiments.py` |
| A | `src/ssi_rac/analyze.py` |
| P | `src/ssi_rac/access_control.py` |
| L | `src/ssi_rac/extended_experiments.py` |

## 2. Fig. 6 实际配置溯源

历史记录 E:2–5：run_id=`71eca776-ae08-4d5b-bf35-e2345c0e599f`；创建时间 `2026-08-22T11:42:43+0800`；包版本 `4.1.0`。T 的 43,200 行全部属于该 run_id，覆盖 6 场景 × 30 种子 × 4 方案 × 60 窗口。历史 `raw_metrics.csv` 有 5,226 行，实际套件是 `risk_simulation`（2,880）、`risk_control_loop_real_path`（2,340）、`risk_detector_validation`（6）；不能仅因 E 的配置列出完整套件就认为这些套件均在本目录执行过。

`VALIDATION_REPORT.md:9,17,26` 将该目录称为正式风险结果；`REAL_RISK_MODIFICATION_REPORT.md:64–65,86–90` 将图 6/6c、风险时间线、绘图源码及 paper 配置关联起来；`PAPER_RISK_SECTION_HALF_PAGE.md:15` 直接引用该目录的 `06c_risk_half_page.png`。这构成本包内最强的图源链。

`A:752–775` 的 `plot_risk()` 优先选择 `ddos`，再选择该场景最小 seed，即 **20260712**。它画的是一次代表性轨迹，**不是 30 次重复均值**。两条 TTL 曲线分别取 `pop_fixed` 和 `adaptive_pop_dual`；完整图输出见 A:835–878，紧凑图见 A:883–961。已目视检查原有完整 PNG，曲线、阈值、攻击阴影及状态条与历史数据相符。最终发表版是否就是完整图或紧凑图，仍无法确认。

| 配置层级 | 七维权重（按漏洞、固件、失败、频率、漂移、网络、敏感度顺序） | 应用判断 |
|---|---|---|
| 正式历史 E:128–136 | 250/250/1800/1800/1900/3500/500 | 本次主依据；总和 10000 |
| `configs/paper.json:81–89` | 同上 | 与历史配置一致 |
| F:65–73，`DEFAULT_TRACE_WEIGHTS_BP` | 250/250/2000/2000/2500/2500/500 | 未提供配置权重时的回退值；不是本次正式运行权重 |
| R:25–33，`DEFAULT_WEIGHTS_BP` | 1800/1400/1500/1500/1800/1000/1000 | 通用/合成路径默认值；不是本次正式运行权重 |

实际调用链：`X.risk_benchmark():650–663,706–715` → `F.trace_weights_from_config():710–717` → `R.RiskStateMachine`。因此没有用默认权重替代历史配置。策略类的 eta、阈值、TTL 和滞回常数未单独写入 E；它们由 `RiskPolicy()` 实例化（X:650），并由历史曲线提供交叉验证。

完整输入 ZIP 的 SHA-256：`3e535602437807306f43b5b72dd52916df49eefa55955cb46abbfae87eebc3fb`。随包数据 CSV 的实测 SHA-256：`26ddc513552de36de6428b2e578efaed2b57504c716dfba847cc0109a64e1974`，与 E:104 相同。没有版本提交哈希或历史源码快照签名，故哈希仅标识此次核查对象，不能证明运行后源码从未改变。

## 3. Eq. (4)：完整风险因素及归一化

基点 bp 的取值范围为 0–10000，对应归一化风险 0–1。`R.clamp_bp():36–37` 采用 Python `round` 后转整数并截断到此区间；`RiskFeatures.to_dict():52–56` 再次执行范围保护。不是七个输入在每个窗口内做和为 1 的归一化。

| 风险因素 / 代码字段 | 实际权重 bp / 比例 | 来源及固定值 | 映射、归一化及代码位置 |
|---|---:|---|---|
| 漏洞 `vulnerability` | 250 / 0.025 | 固定上下文 **500 bp=0.05**；非 ToN_IoT 漏洞观测 | E:124,129；F.`__init__`:180–186；`_features_from_metrics`:541 |
| 固件差距 `firmware_gap` | 250 / 0.025 | 固定上下文 **500 bp=0.05**；非固件版本观测 | E:125,130；F.`__init__`:180–186；`_features_from_metrics`:542 |
| 失败率 `failure_rate` | 1800 / 0.18 | ToN_IoT `conn_state` 的连接失败比例；不是直接测得的认证失败率 | 失败状态集合 REJ/RSTO/RSTR/RSTOS0/RSTRH（F:63）；窗口均值（F.`_window_metrics`:448）；正常分位数归一化后乘检测器门控 g，再取整（F:543–546） |
| 请求频率 `request_frequency` | 1800 / 0.18 | 包强度代理：src_pkts、dst_pkts、duration；不是窗口总请求数/真实监测秒数 | 平均 log1p[(src_pkts+dst_pkts)/max(duration,0.001)]（F:449–458）；分位数归一化 ×g（F:547–553） |
| 行为漂移 `behavior_drift` | 1900 / 0.19 | 七个数值流字段相对正常基线的偏离 | log1p、正常中位数/MAD、偏离截断至 10，再跨维度及行取均值（F:42–50,299–306,413–417,459–467）；分位数归一化 ×g（F:554–560） |
| 网络风险 `network_risk` | 3500 / 0.35 | 流分类概率、连接状态/服务惊异度、目的 IP/端口扇出 | 概率缩放后与启发式风险混合；完整公式见下；F.`_window_metrics`:468–495、`_features_from_metrics`:507–539 |
| 资源敏感度 `resource_sensitivity` | 500 / 0.05 | 固定上下文 **6000 bp=0.60**；不是 ToN_IoT 资源标签 | E:126,135；F.`__init__`:180–186；`_features_from_metrics`:562–564 |
| 合计 | **10000 / 1.000** | 动态四项权重合计 0.90，固定三项权重合计 0.10 | E:128–136；F.`trace_weights_from_config`:715–716；R.`RiskStateMachine.__init__`:191–194 |

`R.RiskStateMachine.raw_score():201–207` 实际计算：`raw_bp = clamp_bp(Σ weight_bp[i] × feature_bp[i] / 10000)`；除以 10000 后才是 0–1 风险。固定项贡献为 250×500/10000 + 250×500/10000 + 500×6000/10000 = **325 bp（0.0325）**，并非初始平滑状态。

### 正常分位数归一化和检测器门控

`F._fit_normal_profile():413–444`：从训练划分的 normal 类均匀选取 6400 行，分成 200 个 32 行窗口。每个原始窗口指标取 q50 为下界 a、q99 为上界 b；若 b≤a，则 b=a+max(|a|×0.05,0.001)。`F._normalize():498–501` 定义 `N(x)=clamp_bp(10000×clip((x−a)/(b−a),0,1))`。**历史记录未保存各指标具体 a、b 数值，未记录；本次未重新拟合计算。**

行为漂移使用的七维数值为 duration、src_bytes、dst_bytes、src_pkts、dst_pkts、src_ip_bytes、dst_ip_bytes。数值强制转换，缺失填 0，负值截断为 0，再 log1p；正常 MAD≤1e−9 时替换为 0.1（F:299–306,413–417）。

令 p 为窗口内逐流随机森林攻击概率均值（F.`_detector_probability`:408–410），则网络分支为：

- `D = clamp_bp(10000 × p / 0.5)`；`g = 0.20 + 0.80 × min(1,p/0.5)`（F:522–535）。
- 类别惊异度是 `mean[−ln(P(conn_state)+1e−6)−ln(P(service)+1e−6)]/2`；未知类别概率先填 1e−6（F:468–480）。
- 扇出是窗口中唯一 `(dst_ip,dst_port)` 数量 / 窗口流数（F:481–487）。
- `H = clamp_bp(0.65×N(惊异度)+0.35×N(扇出))`；`network_risk = clamp_bp(0.75×D+0.25×H×g)`（F:507–539）。
- 失败率、包强度、行为漂移各自先 N 归一化，再乘 g 并 clamp_bp。网络风险不是仅由独立网络告警直接赋值。

## 4. 平滑、授权、TTL 和窗口完整参数表

| 参数 | 本包实际值 / 行为 | 文件、函数及行号 | 历史证据 / 选择依据状态 |
|---|---|---|---|
| 当前观测平滑系数 α（代码 eta） | **0.6**；历史项 0.4 | R.`RiskPolicy`:63；`RiskStateMachine.update`:223–227 | T 全部 43200 行符合；为何选 0.6：**未记录** |
| 更新前初始平滑风险 | **0 bp**；初始 active；window=−1 | R.`RiskStateMachine.__init__`:195–199 | T:122 第一绘图点 raw=626、smooth=376；初始风险不是 0.0376；选择理由：**未记录** |
| τ₁ | **3000 bp=0.3**，低/中边界 | R.`RiskPolicy`:64、`level`:90–98 | 图中 A:810–814；数值选择理由：**未记录** |
| τ₂ | **6000 bp=0.6**，中/高边界 | R:65,90–98 | 同上；选择理由：**未记录** |
| τ₃ | **8000 bp=0.8**，高/严重边界 | R:66,90–98 | 同上；选择理由：**未记录** |
| 恢复阈值 | **2500 bp=0.25，严格小于** | R:67；`RiskStateMachine.update`:247–261 | T:158–160；选择数值理由：**未记录** |
| 中风险确认 | **2 个连续 medium 窗口**，active→restricted | R:68,238–246 | T:137–138；为何选 2：**未记录** |
| 恢复确认 | **3 个连续低于 0.25 的窗口**，仅 restricted→active | R:69,247–262 | T:158–160；为何选 3：**未记录** |
| Tmax | **60 s** | R.`RiskPolicy`:71；`adaptive_ttl_s`:100–106 | T 固定基线恒为 60；选择理由：**未记录** |
| Tmin | **5 s** | R:70,100–106 | 有资格授权时公式下界；选择理由：**未记录** |
| β（代码 ttl_gamma） | **2.0** | R:72,100–106 | 历史 TTL 算术吻合；选择理由：**未记录** |
| TTL 取整及限制 | 风险先 bp 截断；计算 5+55(1−r)²，再限制 [5,60]、round 为整数秒 | R.`adaptive_ttl_s`:103–106 | T 全量按方案规则核对无差异 |
| 固定 TTL 基线 | pop_fixed 为 **60 s**，关闭 continuous_risk 和 adaptive_ttl | `variants.py`，`SCHEMES`:76–85 | A:835–845 / T |
| 监测窗口 | **32 条流 / 逻辑 1 s** | E:105,139；F.`scenario_frames`:655–673；L.`risk_control_loop_benchmark`:405–409,488–490 | 无墙钟时间戳；具体 32/1 的选择理由：**未记录** |
| 轨迹长度 | **60 窗口，0–59** | E:137；X.`risk_benchmark`:699 | T；选择理由：**未记录** |
| 攻击区间 | 起止比例 **0.25/0.60**，即 **15≤window<36** | E:121–122；F.`scenario_frames`:615–618,655–657 | 21 个攻击窗口（索引 15–35）；具体区间选择理由：**未记录** |
| 注入混合比例 | **50%**：16 条 DDoS+16 条 normal；区间外 32 条 normal | E:119；F.`scenario_frames`:620–628,657–667 | 受控调度；为何选 50%：**未记录** |
| 重复次数 / 种子 | **30 次**；基础种子 **20260712**，每次加 repetition | E:23,138；X.`risk_benchmark`:700–710 | 图取最小种子而非均值；具体选择理由：**未记录** |
| 训练块比例 / 块大小 | 目标约 **60% / 256 行**，按每个 type 内行序构块并稳定哈希分配 | E:107–108；F.`__init__`:198–223 | 不是全局连续 256 行原时间块；隔离目的有说明，具体数值理由：**未记录** |
| 正常校准样本数 | **6400** normal 训练行 | E:106；F.`__init__`:225–241 | 正常基线目的有说明；6400 选择理由：**未记录** |
| 分类器采样 / 森林树数 | 每类最多 **4000** 行；**120** 树 | E:109–110；F.`_fit_detector`:338–363 | 具体数值选择理由：**未记录** |
| 森林其余参数 | max_depth=16；min_samples_leaf=3；class_weight=balanced_subsample；n_jobs=−1；random_state=基础 seed | F.`_fit_detector`:355–362；`from_config`:291 | 具体选择理由：**未记录** |
| 检测器满量程概率 | **0.5** | E:120；F.`_features_from_metrics`:518–535 | 有明确窗口概率缩放解释，见第 7 节 |
| 分位数 / 异常基线常数 | q50/q99；退化上界 max(5%×|a|,0.001)；MAD 下限判定 1e−9、替代值 0.1；漂移上限 10 | F.`_fit_normal_profile`:413–444；`_window_metrics`:459–467 | 方法实现明确，具体数值选择依据：**未记录** |
| 强度 / 类别稳定常数 | duration 下限 0.001；未知概率及对数修正 1e−6 | F.`_window_metrics`:453–479 | 防止退化的实现可见；数值依据：**未记录** |
| 混合及门控系数 | 启发式 0.65/0.35；网络 0.75/0.25；门控 0.20/0.80 | F.`_features_from_metrics`:515–539 | 门控目的有说明；系数选择依据：**未记录** |

### Eq. (5) 的准确对应

以当前原始风险 q_t、平滑风险 r_t 表示，代码实现 `r_bp,t = clamp_bp(0.6×q_bp,t + 0.4×r_bp,t−1)`，前置状态为 0。若原论文把 α 定义为历史项系数，则其 α 应对应 0.4；本报告所称 **α=0.6 专指当前观测系数**，原论文符号定义尚不能核对。整数基点取整意味着不应预期与无限精度浮点递推逐位相同。

critical_override 为真时，raw 和 smoothed 直接置 10000（R:219–221）。ToN_IoT 图路径 X:713–715 调用 `machine.update(frame.features)`，未传 override；该例外不是通过攻击标签直接触发。

### Eq. (6) 的授权边界与运行期行为

| 平滑风险范围 | 初始 PDP 决策（完整方案） | 持续监测状态机 |
|---|---|---|
| 0≤r<0.3 | allow；保留请求资源/动作，代码返回每分钟 120 的 obligation | 初始 active；restricted 必须满足额外恢复滞回才回 active |
| 0.3≤r<0.6 | shrink；仅 read 动作可保留（请求不是 read 则动作列表为空），返回每分钟 30 的 obligation | 连续两次 medium 才 active→restricted |
| 0.6≤r<0.8 | reauth；空 scope，TTL=0，不签 RAC | 立即 suspended；下降到 low 不自动恢复 |
| 0.8≤r≤1 | deny；空 scope，TTL=0，不签 RAC | denied；向 PEP 发 suspended 通知，terminal=True |

证据：P.`PDP.decide`:90–139、`issue_rac`:152–154；R.`RiskStateMachine.update`:230–262；`RuntimeRiskController._restricted_scope`:307–317、`update`:333–379。表中 obligation 是 PDP 返回值描述，不额外断言其执行性能。初始授权的 medium→shrink 与持续监测两窗口确认是两条不同路径，不能合并成无滞回的单一状态映射。

### Eq. (24) 的 TTL 和令牌有效期

由代码可确认的是 **T(r)=round[Tmin+(Tmax−Tmin)(1−r)^β]**，Tmin=5、Tmax=60、β=2。没有证据可将它改写成 `Tmax×exp(−βr)` 或其他衰减式。r=0 时 T=60；r=1 时数学函数返回 5，但 PDP 在高/严重风险分支提前返回，不会签发该 5 秒令牌（P:93–109）。X:749–753 也将持续风险方案在当前 high/critical 窗口的图表 TTL 置 0。

实际 RAC 的 `expires_at=issued_at+decision.ttl_s`（P.`issue_rac`:156,186–187）。限制通知过期时间为 now+新 TTL，且在提供原到期时间时取二者最小值（R.`RiskControlDecision.pdp_notice_kwargs`:156–160）。这与图表每窗口重新计算策略 TTL 不同。

## 5. 历史数据核对：恢复规则与 TTL 曲线含义

对原 T 进行只读解析，逐方案/场景/seed/窗口核对平滑递推及图表 TTL 算式：**43200 行平滑值差异数 0，TTL 值差异数 0**。这是原有结果的算术核查，不是重新运行实验；未重新训练检测器或重算窗口原始风险。

下表来自绘图所选 ddos / seed=20260712 / adaptive_pop_dual：

| 窗口 | T 行号 | 原始风险 bp | 平滑风险 bp | 状态 | TTL 秒 | 含义 |
|---:|---:|---:|---:|---|---:|---|
| 0 | 122 | 626 | 376 | active | 56 | 首次更新从 0 开始 |
| 15 | 137 | 4757 | 3107 | active | 31 | 注入开始；第一个 medium |
| 16 | 138 | 4498 | 3942 | restricted | 25 | 第二个 medium，发生限制 |
| 20 | 142 | 5290 | 5256 | restricted | 17 | 本轨迹最高平滑风险、最低策略 TTL |
| 35 | 157 | 4496 | 4641 | restricted | 21 | 最后攻击窗口 |
| 36 | 158 | 1070 | 2498 | restricted | 36 | 第一个严格低于 2500 的窗口 |
| 37 | 159 | 554 | 1332 | restricted | 46 | 第二个仍未恢复 |
| 38 | 160 | 562 | 870 | active | 51 | 第三个恢复 |
| 59 | 181 | 580 | 588 | active | 54 | 终点仍为策略值，而非倒计时 |

因此“连续两个低风险窗口”与源码及历史记录均不一致。窗口序号 36 到 38 的差是 2，但**含首尾一共 3 次低风险观测**，不能把索引差当成确认次数。恢复门槛也不是仅 r<0.3。

X.`risk_benchmark`:730–777 按窗口直接写 `ttl_s`，未保存某个 RAC 的 issued_at/expires_at，也未执行“剩余时间=expires_at−当前时间”。A.`plot_risk`:840–842,929–944 直接画此列。固定基线在全部窗口为 60，自适应值攻击后回升，也与单个令牌倒计时语义不符。图中的 `RAC lifetime`/`Effective TTL` 措辞容易引起误解，论文宜解释为 **policy-assigned TTL per monitoring window**。

另一个局限：X:749–753 的 TTL 清零看的是**当前 risk_level**，不是不可自动恢复的授权 state。因此完整六场景记录中，adaptive_pop_dual 有 **2173 行 state 为 suspended/denied 但 ttl_s>0**；它们不能解释为已恢复访问。绘图选中的 DDoS 轨迹只经历 active/restricted，未暴露这一差异，也未验证高/严重风险处理。高/严重风险结论主要来自授权与控制器源码，不能单凭 Fig. 6 推断。

## 6. 数据标签是否参与评分

结论应分训练阶段和窗口评分阶段表述：

- **直接输入：不参与。** F:42–52、`_model_matrix`:308–326 显式列出流量/端口/协议/服务/连接状态特征，不含 label/type；`_window_metrics`:446–496 和 `_features_from_metrics`:503–565 不读取 label/type。
- **间接影响：存在。** F.`_fit_detector`:354 用 `(training["type"] != "normal")` 作监督目标，384 作评估真值；模型概率随后进入网络风险和其余三项门控。训练后的评分不直接读当前窗口标签，并不意味着模型不依赖标签。
- **分区与校准：存在。** F:198–247 按 type 分组构块、建立正常/攻击池，正常基线只用训练 normal 样本。
- **注入和标记：存在。** F.`scenario_frames`:639–690 从对应攻击池抽流；ground_truth_attack 来自注入区间 inside，attack_fraction 来自注入计数。
- `label` 列属于输入必需列（F:53–62），此路径实际训练真值使用 `type`，不是把数值 label 加入 Eq. (4)。`tests/test_trace_risk.py:43–51` 有更改同一窗口 label/type 后特征应不变的测试；本次只检查该测试源码，未运行。它仅检查既定训练模型下的窗口特征隔离。

`F:6–7` 和 X:646 的简略注释若被理解为标签“只有”选样作用，会遗漏训练阶段；`REAL_RISK_MODIFICATION_REPORT.md:49–50`、`data/ton_iot/README.md:48–50` 的完整说明与实现相符。

## 7. 参数选择依据、引用及历史调参记录

| 项目 | 找到的原有证据 | 可支持的结论与限制 |
|---|---|---|
| 满量程概率 0.5 | `REAL_RISK_MODIFICATION_REPORT.md:40–42`；`data/ton_iot/README.md:57–61`；F:518–525 | 有明确配置解释：逐流概率平均后，50% 注入会接近 0.5，将此操作点映射到满量程；这不是证明 0.5 普遍最优 |
| 检测器门控 | F:527–535 | 注释说明正常流子集也可发生分布漂移，门控用于降低分类器认为良性的异常窗口触发限制；0.20/0.80 的具体来源**未记录** |
| 训练/评估隔离、正常基线 | 修改说明:27–32,54–58 | 有减少相邻同源流泄漏、避免攻击污染正常基线的设计解释；256、60%、6400 的数值论证**未记录** |
| 受控注入 | 修改说明:33–35,57,80–82 | 有重复性及逻辑时间限制说明；32、60、50%、25%–60% 的具体选值依据**未记录** |
| 七维权重和三个固定值 | E:123–136；F:180–186；修改说明:36–39,64 | 值与上下文属性明确；未提供权重拟合、专家打分表、固定值测量来源或优化目标；选择依据**未记录** |
| α、阈值、TTL、确认窗口 | R:63–72；`PAPER_EXPERIMENT_SECTION.md:49–51` | 配置及函数可定位；具体数值参考文献、敏感性分析、最优性证据**未记录** |
| 数据集参考文献 | `data/ton_iot/README.md:18–27` 列出 Alsaedi 等，IEEE Access 2020，TON_IoT telemetry dataset，卷 8，165130–165150 | 这是包内给出的数据来源引用，不能转作风险权重、阈值或 TTL 常数的依据；未进行外部文献真实性审查 |
| 专家规则描述 | R:1–4 称模型为可复现专家规则仿真 | 仅属方法自述，不构成某个数值由专家验证的证据 |
| 历史调参过程 | 正式目录名含 paper_calibrated；修改说明描述了概率缩放及真实流替换；另有非风险回归目录 | 可确认存在校准设计说明与不同默认配置；未发现逐次候选参数、目标函数、搜索轨迹、前后效果对照或带版本的调参日志，**历史调参记录：未记录** |

本次检索范围包含所有随包 Markdown、JSON 配置、相关 Python 模块、测试源码及 verification 结果。现有验证报告声称测试通过，并非本次重新验证结果；“结果表现良好”也不能反向推导参数的原始选择理由。

## 8. 与公式及 Fig. 6 的一致性清单、尚无法确认的问题

| 核查对象 | 判定 |
|---|---|
| Eq. (4) 七因子加权模型 | 实现与历史配置可定位；通用默认与正式权重不同；缺原公式全文，不能确认论文列出的因素名称、含义及权重是否一致 |
| Eq. (5) 指数平滑 | 代码与历史 CSV 一致；当前项系数 0.6，前置状态 0；原论文 α 乘哪一项尚无法确认 |
| Eq. (6) 风险决策 | 0.3/0.6/0.8 及 allow/shrink/reauth/deny 清晰；运行期另有确认、恢复和停用状态；缺原文不能确认其是否充分描述滞回 |
| Eq. (24) TTL | 本包为带下界的幂函数、整数秒取整；所有历史图表 TTL 符合；原论文是否同一函数形式尚无法确认 |
| 连续两个低风险窗口恢复 | **不一致：本包是连续三个且严格低于 0.25** |
| Fig. 6 数据、选择逻辑与原有 PNG | 包内链条一致；选 ddos、最小 seed、单次轨迹；最终刊载图与版本归属尚无法确认 |
| TTL 曲线语义 | 可确认是逐窗口策略值，不是剩余寿命或逐窗口真实重签日志；停用状态与正 TTL 并存时尤其不可当作有效授权 |
| 标签“仅标记/构造区间” | **不完整：还参与训练、评估、数据划分和正常样本筛选** |

其他未确认项：历史运行未单独导出完整 RiskPolicy、归一化分位数数值、训练模型及类别编码映射；T 只有六个原始指标，没有七个最终归一化特征列，不能在不重做校准的条件下逐行独立复算 Eq. (4)。源行记录仅有最小/最大行号，不能等同于每个窗口完整的抽样行列表。E 未记录 scikit-learn 版本，而 `VALIDATION_REPORT.md:5–6` 写 Python 3.11/scikit-learn 1.7.2，E:6 则写 Python 3.12.13；这些文档元信息不能视为完全同步的运行环境快照。缺少终端逐步执行日志、论文定稿和源码提交标识，无法进一步提高最终刊载图的溯源确定性。

## 9. 可用于 Section 6.1 的英文参数说明

以下段落忠实描述本包已核实的正式风险配置，**已采用三窗口恢复规则**；提交论文前需对照原文确认 α、β 的符号约定和公式编号。

> In the ToN_IoT DDoS experiment, the risk score combined vulnerability, firmware gap, connection-failure rate, packet-intensity-based request frequency, behavioral drift, network risk, and resource sensitivity with weights of 0.025, 0.025, 0.18, 0.18, 0.19, 0.35, and 0.05, respectively. Vulnerability, firmware gap, and resource sensitivity were fixed at 0.05, 0.05, and 0.60; the remaining factors were derived from network-flow observations and the trained detector. Rule-based window metrics were normalized using the 50th and 99th percentiles of normal calibration windows, clipped to [0,1], and modulated by detector confidence. Network risk combined the mean flow-level attack probability, scaled by a full-scale probability of 0.5, with categorical surprise and destination fan-out. Scores were represented in integer basis points and exponentially smoothed with a current-observation coefficient of 0.6, starting from zero. The risk thresholds were 0.3, 0.6, and 0.8, corresponding to restricted authorization, reauthentication, and denial at the PDP. Runtime restriction required two consecutive medium-risk windows; recovery from the restricted state required three consecutive windows with smoothed risk below 0.25. High and critical risk stopped access and did not automatically recover as risk decreased. For eligible authorization, the policy assigned an integer TTL of round[5 + 55(1 − r)²] seconds; high- and critical-risk decisions did not issue a RAC. Each logical one-second monitoring window contained 32 flow records, and DDoS flows comprised 50% of the records in windows 15–35 of each 60-window trajectory. Each attack scenario was repeated 30 times. Labels were used for detector training and evaluation, data partitioning, calibration-sample selection, controlled injection, and ground-truth annotation, but were not direct inputs to window-level risk scoring. Fig. 6 shows the DDoS trajectory with seed 20260712 and plots the policy-assigned TTL at each window, rather than the remaining lifetime of an individual RAC. These windows are controlled scheduling units, not reconstructed wall-clock intervals from the dataset.

不得在该段后添加“参数经最优搜索获得”“依据某文献确定阈值”或“经专家验证”等说法：相应原有证据**未记录**。
