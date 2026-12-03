# 80 位 NonceMap 安全边界核查

## 判断

**建议采用方案 A。** 现行 80 位映射限制了匿名证明对完整外层转录的通用绑定强度，应在 §4.2.2、§5.1–5.2 和 §6.1 明确说明。论文级风险评为**高**，因为整体 128 位的表述没有依据。原型运行风险评为**有条件、中等**，适用于已认证 Verifier、未泄露密钥、诚实上下文、单 Verifier 使用原子挑战状态的证据范围。现有静态核查和历史测试没有确认针对这些实测前提的未授权访问。恶意合法 Holder、跨 Verifier 或多 PEP 的组合安全仍待分析。当前可按收窄声明的路线返修。

## 事实与代码

| 层 | 核实行为 |
|---|---|
| 基础挑战 | Verifier 的 ChallengeStore 发出 16 随机字节的十六进制串，通常为 32 字符。源是 secrets.token_hex。默认 120 s，以单调时钟判断。 |
| 上下文 | resource_id、action、policy_id、risk_score_bp、risk_level、epoch、nonce、domain、verifier_id 全部进入 AccessContext.to_dict。风险用整数 bp。 |
| 完整映射输入 | 域标签 SSI-RAC-ANONCREDS-NONCE-v2。parts 按顺序为 RBVP-PROOF-v2、verifier_id、基础挑战、完整上下文字典、pid、临时会话公钥、注册表完整版本映射、撤销时间戳。基础挑战和 verifier_id 有意同时出现在外层字段及上下文中。 |
| 编码 | 按紧凑排序 UTF-8 JSON 对上述对象编码，SHA-256 输出 32 字节。取前 10 字节，big-endian 无符号解释，用 max(1,value) 将 0 映为 1，最终十进制字符串。输出范围 1…2^80−1，1 有双重来源。代码没有额外一轮“先做论文 χ，再对 χ 单独哈希”；如以 χ 记完整摘要，应明确它就是该域分离对象的 SHA-256。 |
| AnonCreds 请求 | 完整方案的 generation 和 verification 各自用同一函数构建 PresentationRequest，nonce 字段是上述字符串。请求同时限定三个 cred_def_id、固定披露列表和同一时刻的非撤销区间。请求没有激活数值谓词。A1 的映射仅接收另一域标签及基础挑战。 |
| 会话签名 | Ed25519 临时私钥签署另一份 canonical JSON，字段为 domain_separator=RBVP-POP-v2、base_challenge、完整 context、pid、ephemeral_public_key、presentation_digest、registry_versions、revocation_timestamp。展示摘要是完整原始 presentation.to_json() UTF-8 字节的 SHA-256。P3 ExactProof 适配器保留这串字节且调用原生校验。 |
| 核验顺序 | expected_context 全字段相等 → 基础挑战已签发且未使用、未过期 → 撤销时戳和版本 → 原生 CL 验证 → 用呈现携带的会话公钥验证 Ed25519 → raw/encoded 和业务声明 → 同锁原子消费基础挑战。 |
| UsedNonce | 原型在 Verifier 内存中以**基础挑战字符串**为键，分别记录签发和消耗时刻。预检和最终消费是两个步骤，consume 在锁内再次检查并写入，同挑战最多一次通过最终提交。每 1,000 次签发剪除超过 2×TTL 的记录。消费记录领先于过期检查，清理后旧挑战变为 unknown。与 80 位 proof nonce 的去重无关。P3/P4/P5 还按 challenge nonce 索引服务端保存的预期上下文，在认证时取出并删除，原型此路径对无效提交也会消耗网关路由中的 challenge。 |
| RAC 请求重放 | 独立 PEP 存储为进程内请求 nonce 集合与按 rac_id 的最大序号，另有通知 nonce/state_seq。访问时签署资源、动作、audience、序号、时间戳、nonce、正文哈希和 rac_id。默认请求时偏 30 s。检查与成功状态提交在同锁中；此实现没有给 PEP 请求 nonce 集合设置与 ChallengeStore 相同的 120 s 剪枝。没有跨进程、跨 PEP 的原子共享或重启持久化证据。 |

代码的完整路径和行号见 nonce80_source_evidence.csv。历史项目与 P1 固定副本中的 core.py、anoncreds_system.py 与 access_control.py 文件哈希相同。

## 底层约束及 λ

AnonCreds v0.2.3（发布标签指向 f445039）的 PresentationRequest payload 使用 Nonce 类型。Nonce.to/from_dec 路径要求非空 ASCII 数字串并进入原生大整数解析，序列化为字符串。该标签的单元测试显式接受 “0” 和一个超过 80 位的十进制整数。CL 依赖声明为 0.3.2，CL 源码中的 LARGE_NONCE=80 是默认随机 nonce 生成宽度。Prover 和 Verifier 对同一个 nonce 的大整数表示进入原生 Fiat–Shamir 转录，原生挑战还包含证明的其他转录项。因此，“绑定接口映射到 80 位”是实现选择，“库只支持 80 位”没有依据。这里只核对版本源码和已有实测依赖记录；未重新证明跨版本、所有语言绑定或所有部署环境支持更宽的值。 [AnonCreds v0.2.3](https://github.com/anoncreds/anoncreds-rs/releases/tag/v0.2.3) · [Nonce 类型及单测](https://github.com/anoncreds/anoncreds-rs/blob/v0.2.3/src/data_types/nonce.rs#L38-L56) · [PresentationRequest](https://github.com/anoncreds/anoncreds-rs/blob/v0.2.3/src/data_types/pres_request.rs#L15-L25) · [CL 依赖声明](https://github.com/anoncreds/anoncreds-rs/blob/v0.2.3/Cargo.toml#L26-L30) · [CL 默认宽度](https://github.com/anoncreds/anoncreds-clsignatures-rs/blob/v0.3.2/src/constants.rs#L23-L25) · [CL 生成](https://github.com/anoncreds/anoncreds-clsignatures-rs/blob/v0.3.2/src/prover.rs#L1000-L1008) · [CL 验证](https://github.com/anoncreds/anoncreds-clsignatures-rs/blob/v0.3.2/src/verifier.rs#L301-L310)

λ=128 可用于说明论文名义参数和 16 字节基础挑战的来源。SHA-256、Ed25519、CL、累加器及 80 位绑定有各自参数及假设。原型调用库默认 CL 参数，没有把 λ 传作统一强度参数。P3 保存的同一实验公有凭证定义中，ID、Cap、Sta 三个 CL 模数实测位数均为 2050，只读取了公有字段长度。模数位长和 Ed25519 名称均不能替代组合安全证明。 [Ed25519 定义](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1)

## 理论边界与威胁模型

- **任意两输入碰撞。** 把截断摘要近似为均匀随机值，q 个独立输入的碰撞概率在小概率区间约为 q(q−1)/2^81，生日数量级约 2^40。0/1 合并造成极小偏差。这个量级只衡量可自由比较的映射输出，不等于以同样成本使受保护资源接收未授权请求。
- **固定目标。** 已固定目标 nonce、或已有证明绑定的源输入时，单目标通用原像/第二原像约 2^80 次映射评估，q 次独立尝试约 q/2^80。若目标数量、接受范围或注入权限扩大，有效模型随之改变。这里不把两边自由搜索的生日界套给固定呈现。
- **随机挑战的限制。** 诚实 Verifier 的 128 位新鲜挑战限制提交之前的预计算及现有会话复用，并与 120 s、本地一次性提交一起限制可被接受的转录。挑战对 Holder 下发后是已知值。合法 Holder 仍控制自己提交的 pid 和会话公钥，理论上也可以请求不同的资源或操作，在 P3 实验入口这些业务字段取服务端固定上下文。风险、epoch、域、Verifier 身份及核验时的注册表版本来自可信端。通用实现如果允许可变业务输入，应区分“发起请求时影响上下文”与“任意改写服务端已保存上下文”。随机挑战没有把 80 位映射增宽，也没有证明每个已知挑战只允许一个可能转录。
- **只观察报文、没有会话私钥的外部方。** 对原公钥、原展示的签名，任何上下文、基础挑战、pid、撤销状态或展示摘要的改变一般会使原签名失效。即使映射有碰撞，原公钥固定时仍需满足签名验证，且传输路径以认证信道为假设。如果公钥发生替换，验证方查的是提交转录里的公钥，其与 CL 展示的关系经过 nonce 绑定；因此不能把防替换归结为外部签名算法本身。
- **恶意合法 Holder、签名者与合谋。** Holder 持自己的会话私钥，可对自己的另一个外层转录签名。更换公钥时也可以用对应会话密钥签名。对可签名的两个有效转录，Ed25519 的完整消息保护不等同于匿名证明对完整消息的独立承诺。若模型给参与方两个可接受转录的足够选择空间，任意对相等的 proof nonce 可能使旧证明满足另一份相同 CL 请求条件。此时仍必须有当前且尚未消费的正确挑战、匹配的披露项/cred def/时戳和有效非撤销材料，并通过 scope/业务声明及 PDP 风险策略。跨上下文复用证明不自动意味着无凭证者可获授权或已撤销凭证可恢复。历史 A1 说明 nonce 绑定必要，不能拿消融的成功率证明完整方案存在实际转移。
- **重放状态的保护范围。** 一次性基础挑战消耗可防原样完整呈现在同一 Store 被再次接受；PEP 请求检查约束同进程重复签名请求、过期请求与乱序序号。它不会检测不同基础挑战上的 80 位摘要相等，不会给恶意签名者补回证明绑定强度，也不能保证跨 PEP、重启、复制钱包或网关信任破坏下的安全。

## 返修处理

A 路线保留本次已测试构造，把上述边界写入 nonce 定义、威胁模型、风险绑定属性、摘要/结论及实验复现配置。避免“风险变化必然导致不同 nonce”“证明与完整转录 128 位唯一绑定”等全称断言。可以明确签名在固定公钥且持钥方诚实的模型下提供独立的完整消息认证。

B 路线只有在必须保留强恶意 Holder 或更强通用绑定目标、编辑明确要求，或完成协议分析后确认实际绕过时，再进入版本化协议变更评审。候选方向包括经兼容性验证的更宽公开 nonce，或将完整转录纳入匿名证明本身可验证的公开承诺。若目标是一般碰撞安全约 128 位，128 位输出仍仅约 64 位生日界。任何变更需要新的域/版本、格式兼容和证明模型说明，核对 §4 的映射、生成/验证公式及交互图，重新验证 P1、历史负向/消融与关联 P2–P5 指标，不能把旧结果直接迁移为新构造实测。未生成碰撞样本，未执行攻击或改变机制。
