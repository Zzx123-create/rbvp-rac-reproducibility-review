# 树莓派兼容性核查

在已核验 SSH 主机密钥后，使用 `/home/lab/RBVP_RAC/` 下的独立目录 `/home/lab/RBVP_RAC/phase1_20261202_7zj3k2` 执行。运行前按 `ORIGINAL.sha256` 逐文件校验原 V4.1.0 源码、配置和历史结果副本。原实验入口为 `run_experiment.py`，原正式配置为 `configs/paper.json`。本阶段由独立脚本直接调用原模块。

| 项目 | 实际观察 |
|---|---|
| 板卡 / 架构 | Raspberry Pi 4 Model B Rev 1.5 / `aarch64`，64 位 |
| 系统 | Debian GNU/Linux 12 (Bookworm)，glibc 2.36 |
| Python / 虚拟环境 | 3.11.2 / `/home/lab/RBVP_RAC/.venv` |
| 原生依赖 | AnonCreds 0.2.3，Cryptography 46.0.3 |
| CPU / 频率 | 4 核，采样时 1800 MHz，系统调频上限 1800 MHz，驱动报告上限 1800 MHz |
| 内存 / 磁盘 | `MemTotal` 3882992 kB，`MemAvailable` 2698392 kB；项目盘可用 0.12 GiB |
| 温度与降频 | 测前 49.6 °C、测后 55.5 °C，前后均为 `throttled=0x0` |

虚拟环境处理：复用既有独立虚拟环境，未安装新包。实际依赖、`pip check` 与读取失败记录见 `pi_environment.json`。

`run_paper.ps1` / `run_quick.ps1` 是 Windows 专用入口。原历史环境记录的 Windows 路径只是档案字段。本阶段使用 Bash 和 Linux 临时目录，动态 tails 路径由原 AnonCreds 实现获取。没有安装 ToN_IoT 数据集或机器学习依赖。新增环境采样器和最小验收入口，协议源码没有修改，也没有引入上一版网络实验的转录变更。ARM64 动态兼容性结论限当前功能与预实验路径，结果为 **通过**。

`pip check` 未发现依赖冲突。阶段一用到的原生证明和签名动态库均已在 ARM64 实际运行。当前剩余磁盘空间约 120 MiB，需在正式批量采样前处理。阶段一未采集 Docker、绘图或完整数据集组件在此设备上的兼容性证据。
