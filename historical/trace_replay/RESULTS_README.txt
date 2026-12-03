结果使用说明
============

1. summary.csv 包含 count、mean、std、median、P95、P99 和 95% CI。
2. pairwise_statistics.csv 是正式配置下的 Wilcoxon、Holm 校正和效应量。
3. attack_summary.csv 中消融组的预期漏洞可能有高接受率，这不是程序失败；
   应结合 expected_acceptance 和 pass_rate 解读。
4. risk_timeline.csv 使用 ToN_IoT 真实流记录的受控逻辑窗口注入；注入
   顺序和一秒窗口不是现场时间。网络和暴露窗口仍为参数化仿真。
5. concurrency_rac_path 只测共享 PEP 的 RAC 在线路径，不含每台设备首次
   AnonCreds 证明。
6. revocation_capacity 是注册表最大容量，不等于预填充了同等数量凭证。
7. 注册表级 VC-RAC 联动可能使同注册表的未撤销会话一起重认证；这是
   保持标准 AnonCreds 撤销索引隐藏性的保守代价。
8. lifecycle_real_crypto 在独立子进程中先创建三类公共基础设施，再批量
   签发 Holder，分别记录固定初始化、批量签发、单 Holder 均摊成本和存储。
   AnonCreds 保留撤销索引 0，因此容量 C 最多签发 C-1 个 Holder。
9. risk_control_loop_real_path 使用 ToN_IoT 受控轨迹注入；通知签名、PEP
   验签、状态落地和下一请求门控均执行真实协议代码。
10. full_auth_concurrency_real_crypto 使用每Holder独立环境，测量完整RBVP
     生成和验证；与只测RAC门控的concurrency_rac_path必须分开解读。
11. 会话基线图左侧保留四方案完整量程，右侧只放大三种 token 方案；
    两个子图来自同一批原始数据，并另存 *_data.csv 供逐点审计。
12. 网络主图展示配置中的最大访问次数 N；其他 N 的结果仍保留在
    raw_metrics.csv 和 summary.csv 中，不做静默平均。
