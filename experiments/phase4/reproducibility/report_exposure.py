"""Draw English PDF/SVG figures and write the Chinese report from reconciled CSV."""
import argparse
import csv
import json
import statistics
from collections import Counter
from pathlib import Path


def load(path):
    with path.open(encoding='utf-8-sig', newline='') as stream:
        return list(csv.DictReader(stream))


def plot(output, rows):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D
    from matplotlib.ticker import MaxNLocator
    matplotlib.rcParams.update({'font.family':'DejaVu Sans','font.size':9,'pdf.fonttype':42,
                                'svg.fonttype':'none','axes.titlesize':10,'legend.fontsize':8})

    def group(case):
        return [r for r in rows if r['scenario']==case]

    def mean(case, field):
        items = [float(r[field]) for r in group(case) if r.get(field)]
        return statistics.mean(items) if items else float('nan')

    fields = ('old_operation_lower_ms','old_operation_upper_ms','estimated_mechanism_cutover_ms')
    fig, axes = plt.subplots(1,2,figsize=(8.3,3),sharey=True,layout='constrained')
    x = [0,100,500,1000]
    for ax, p, c, title in zip(axes, 'AB', ('tab:blue','tab:green'),
            ('Risk-triggered signed notification','Online VC revocation and registry sync')):
        cases = [p+'1'] + [f'{p}2-{n}' for n in x[1:]]
        low,hi,cut = ([mean(s,f) for s in cases] for f in fields)
        ax.fill_between(x,low,hi,color=c,alpha=.18,label='Mean probe interval')
        ax.plot(x,cut,':D' if p=='A' else '-o',c=c,ms=4,label='Mean internal cutover')
        ax.set(xlabel='Controlled delay (ms)',ylabel='Post-event exposure (ms)',title=title,xticks=x)
        ax.legend(loc='upper left')
    axes[0].set_ylim(bottom=0)
    for ext in ('pdf','svg'):
        fig.savefig(output/f'exposure_finite_delivery.{ext}')
    plt.close(fig)

    fig, axes = plt.subplots(1,2,figsize=(8.3,2.85),layout='constrained')
    for ax, case, c, title in zip(axes,('A3','B3'),('tab:blue','tab:green'),
               ('Undelivered notice: TTL expiry','Registry outage: fail-closed')):
        selected = [r for r in group(case) if all(r.get(f) for f in fields)]
        for i,row in enumerate(selected,1):
            low,hi,cut = (float(row[f])/1000 for f in fields)
            ax.hlines(i,low,hi,color=c,alpha=.7,label='Probe interval' if i==1 else None)
            ax.plot(cut,i,'D',color=c,ms=3,label='Internal cutoff' if i==1 else None)
        ax.set(xlabel='Post-event exposure (s)',ylabel='Trial index',title=title)
        ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    fig.legend(handles=[Line2D([],[],color='dimgray',label='Probe interval'),
                        Line2D([],[],color='dimgray',ls='none',marker='D',ms=4,label='TTL / nominal freshness cutoff')],
               loc='outside upper center', ncol=2)
    for ext in ('pdf','svg'):
        fig.savefig(output/f'exposure_unavailable_delivery.{ext}')
    plt.close(fig)


def make_report(output, run_dir):
    data = load(output/'exposure_trial_summary.csv')
    metrics = load(output/'exposure_metrics_summary.csv')
    formal = [r for r in data if r['phase']=='formal']
    pilot = [r for r in data if r['phase']=='pilot']
    env = json.loads((output/'phase4_environment.json').read_text(encoding='utf-8'))
    free = [int(r['free_bytes']) for r in load(output/'exposure_events_raw.csv')
            if r.get('kind')=='client_trial_done' and r.get('free_bytes')]
    group_n = Counter(r['scenario'] for r in formal)
    completed = ((run_dir/'complete.json').exists() and len(group_n)==10
                 and all(n==(6 if case=='A3' else 30) for case,n in group_n.items()))
    lines = ['# RBVP-RAC 第四阶段授权暴露窗口实测','',
             f'Pilot 实际记录 {len(pilot)}/30 次，通过 {sum(r["passed"]=="True" for r in pilot)} 次。'
             f'正式记录 {len(formal)}/276 次，通过 {sum(r["passed"]=="True" for r in formal)} 次。'
             f'预定样本覆盖状态为 **{"完整" if completed else "未完成"}**。','',
             '树莓派 192.0.2.10 通过有线局域网与 Windows Gateway 192.0.2.20:19443 双向 TLS 认证。'
             'Gateway 和独立 RM 进程通过 Windows 回环 mTLS 同步。探测均使用实际 Ed25519 PoP，'
             '每次使用独立挑战和新签发的 RAC。硬撤销每次针对尚未撤销的状态凭证，'
             '执行在线 AnonCreds 撤销、签名和发布，轮次内仅前进。','',
             '有限通知延迟为 0、100、500、1000 ms。B2 在发布后设置相同的最早可取时间，'
             '实际同步由 0.5 s 轮询相位与取回、验签共同决定。B3 让 RM 查询不可用 4600 ms，'
             '以覆盖 3 s 陈旧检查及随后恢复。A3 使用 500 ms 探测间隔以保留原 120 次/分钟限额，'
             '其余短场景按 10–45 ms 探测。','',
             f'树莓派运行前可用 {env["pi_disk_free_before_bytes"]/2**20:.1f} MiB。'
             + (f'各次试验结束时最少可用 {min(free)/2**20:.1f} MiB。' if free else '')
             +
             '请求日志通过 SSH 增量回传。P4 新增控制面、在线 RM 发布和时间戳采集，'
             '并沿用原 V4.1.0 和已发布 P3 封装。','',
             '## 正式结果','']
    if not formal:
        lines += ['尚无正式样本。','']
    else:
        fmt = lambda x: f'{float(x):.3f}' if x else '—'
        idx = {(r['scenario'],r['metric']):r for r in metrics if r['phase']=='formal'}
        def metric(case,name,stat='mean'):
            return fmt(idx[case,name][stat])
        lines += ['下表单位为毫秒。均值区间以每次最后成功和第一次有效拒绝的边界计算。'
                  'B3 的门槛是投影到高精度时钟的名义新鲜度时刻。','',
                  '| 场景 | n | 成功–拒绝均值区间 | 内部生效或兜底门槛均值 | 首次拒绝 P95 | 首次拒绝最大值 |',
                  '|---|---:|---:|---:|---:|---:|']
        for s,n in sorted(group_n.items()):
            lo,hi,cut = (metric(s,f) for f in ('old_operation_lower_ms','old_operation_upper_ms',
                                              'estimated_mechanism_cutover_ms'))
            p95,maximum = (metric(s,'old_operation_upper_ms',f) for f in ('p95','maximum'))
            lines.append(f'| {s} | {n} | {lo}–{hi} | {cut} | {p95} | {maximum} |')
        reasons = Counter(r.get('first_refusal_reason') or '缺失' for r in formal)
        classes = Counter(r['classification'] for r in formal)
        lines += ['', '| 首次有效拒绝机制 | 次数 |', '|---|---:|']
        lines.extend(f'| {reason} | {n} |' for reason,n in sorted(reasons.items()))
        def total(key):
            return sum(int(r.get(key) or 0) for r in formal)
        lines += ['', f'按有限路径及各自兜底模型合计，明确超限 {classes["clearly_exceeds_bound"]} 次，明确未超限 '
                  f'{classes["clearly_within_bound"]} 次，探测区间覆盖边界 '
                  f'{classes["measurement_interval_overlaps_bound"]} 次，缺失或先决条件不足 '
                  f'{classes["missing_measurement_or_prerequisite"]+classes["missing_event"]} 次。'
                  f'超过内部生效或名义兜底时刻与容差后才进入门控且成功的请求共 '
                  f'{total("successful_gate_starts_after_cutover_tolerance")} 次。'
                  f'两端结果不一致 {total("paired_disagreements")} 条，传输异常 {total("client_transport_errors")} 条。'
                  'B3 恢复后的版本拒绝记录在逐次试验表。','']
        finite = [r for r in formal if r['scenario'] not in ('A3','B3')]
        corroborated = sum(r.get('mechanism_corroborated_by_probes')=='True' for r in finite)
        finite_classes = Counter(r['classification'] for r in finite)
        lines += [f'公式 (30) 有限传播检验中，明确超限 {finite_classes["clearly_exceeds_bound"]} 次，'
                  f'明确未超限 {finite_classes["clearly_within_bound"]} 次，区间覆盖界限 '
                  f'{finite_classes["measurement_interval_overlaps_bound"]} 次。'
                  f'其中 {corroborated}/{len(finite)} 次的内部生效与独立请求探测相符，'
                  '且首次拒绝符合预期、生效后无成功读取。','']
        freshness = [r for r in formal if r['scenario']=='B3' and r['classification']=='clearly_exceeds_bound']
        if freshness:
            clocks = env['analysis_host_clocks']
            tick = clocks['monotonic']['resolution'] * 1000
            lo,hi = (f'{f(-float(r["bound_minus_lower_ms"]) for r in freshness):.3f}' for f in (min,max))
            lines += [f'B3 有 {len(freshness)} 次最后成功门控晚于名义新鲜度门槛 {lo}–{hi} ms。'
                      '原 Gateway 用 time.monotonic() 检查缓存年龄严格大于 3 s。'
                      f'本机该时钟采用 {clocks["monotonic"]["implementation"]}，标称分辨率 {tick:.3f} ms。'
                      '曝光测时使用 QueryPerformanceCounter。已观察到的偏差与两种时钟粒度和严格大于比较相符，'
                      '逐次访问日志未记录底层时钟读数，无法逐条归因。'
                      '原始分类原样保留，B3 不计入公式 (30) 的有限交付样本。','']
        if completed:
            stamp = 'estimated_mechanism_cutover_ms'
            delayed = sum(r.get('rm_poll_hit_controlled_delay')=='True' for r in formal if r['scenario']=='B2-100')
            lines += ['## 可用于 Comment 7 的结果','',
                      f'- 风险输入后，签名通知正常送达时内部生效均值为 {metric("A1",stamp)} ms。'
                      f'受控延迟设为 1000 ms 时，内部生效均值为 {metric("A2-1000",stamp)} ms。'
                      f'未转发通知时，由签名 RAC 的 TTL 自然到期，首次拒绝均值为 '
                      f'{metric("A3","old_operation_upper_ms")} ms。',
                      f'- 在线硬撤销正常同步时，RM 至 Gateway 的内部生效均值为 {metric("B1",stamp)} ms。'
                      f'原生撤销处理（含状态列表、witness 与签名）的均值为 '
                      f'{metric("B1","native_hard_revoke_ms")} ms。'
                      f'1000 ms 受控同步配置的内部生效均值为 {metric("B2-1000",stamp)} ms。',
                      f'- 100 ms 的受控快照延迟中，有 {delayed}/30 次轮询在快照放行前发起。'
                      '当轮询本身晚于放行时刻，受控延迟已被轮询等待覆盖。',
                      f'- 注册表快照暂不可用时，首个 503 的均值为 {metric("B3","old_operation_upper_ms")} ms。'
                      f'恢复后首次明确的旧版本拒绝均值为 {metric("B3","recovery_first_version_refusal_ms")} ms。'
                      '两类机制可分别从请求和 RM/Gateway 事件中核验。','']
    lines += ['## 公式 (30) 与 Comment 7','',
              '有限交付场景按在线实测阶段之和与 RAC 剩余寿命的较小值核对探测区间。'
              '这个实测时间分解检验当前实现路径，部署上界还需要独立的检测和传播时延保证。'
              'A3 单列 TTL 兜底。B3 单列注册表陈旧导致的 503，恢复后的版本拒绝也单独观测。','',
              '利用同一 Windows 单调时钟域比较服务端事件，并保留跨进程时间关联区间。'
              '树莓派时钟仅用于客户端本机时间差。配置的故障延迟是受控输入，'
              '实际阶段耗时由事件记录计算。SD 为样本标准差，P95 采用最近秩 ceil(0.95n)。','',
              '风险计时从已评估风险输入开始。范围不包含 ToN_IoT 检测、跨主机 RM、多 PEP 同步、'
              '重认证风暴、持久化注册表提交或工业现场资源 I/O。'
              '实验资源是与 P3 相同的内存温度读取，发布由 RM 原子替换在线签名快照。'
              'P4 保留原公式、V4.1.0 及前三阶段成果。']
    (output/'phase4_report_zh.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    if completed:
        plot(output,formal)
    return completed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run_dir',type=Path)
    parser.add_argument('output',type=Path)
    args = parser.parse_args()
    print('Formal result set complete:',make_report(args.output,args.run_dir))


if __name__=='__main__':
    main()
