"""Write P5 Chinese reports and English paper-style vector plots."""
import argparse
import csv
import json
import statistics as st
from collections import Counter
from pathlib import Path

from analyze_phase5 import stats,write_csv


def load(path):
    with path.open(encoding='utf-8-sig',newline='') as stream:
        return list(csv.DictReader(stream))


def number(row,key):
    return float(row[key]) if row.get(key) else None


def pooled(rows,key,ci=False):
    return stats([number(row,key) for row in rows],ci)


def fmt(x, digits=3):
    return '—' if x is None else f'{x:.{digits}f}'


def avg(rows,key):
    return pooled(rows,key)['mean']


def charts(out,events,runs):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    matplotlib.rcParams.update({'font.family':'DejaVu Sans','font.size':9,'pdf.fonttype':42,
                                'svg.fonttype':'none','axes.titlesize':10,'legend.fontsize':8})

    def export(fig,name):
        for ext in ('pdf','svg'):
            fig.savefig(out/f'{name}.{ext}')
        plt.close(fig)

    def line(ax,x,selected,key,label,style,color,scale=1):
        s=[pooled(rows,key,True) for rows in selected]
        means=[q['mean']*scale if q['mean'] is not None else float('nan') for q in s]
        lo=[(q['mean']-q['ci95_lower'])*scale if q.get('ci95_lower') is not None else 0 for q in s]
        hi=[(q['ci95_upper']-q['mean'])*scale if q.get('ci95_upper') is not None else 0 for q in s]
        ax.errorbar(x,means,yerr=[lo,hi],fmt=style,color=color,label=label,capsize=3,ms=4)

    a=[r for r in events if r['stage']=='formal' and r['suite']=='single']
    b=[r for r in runs if r['stage']=='formal' and r['suite']=='frequency' and r['backoff_ms']=='0']
    c=[r for r in runs if r['stage']=='formal' and r['suite']=='frequency' and r['hz']=='6']
    if a:
        x=sorted({int(r['n']) for r in a})
        selected=[[r for r in a if int(r['n'])==n] for n in x]
        fig,ax=plt.subplots(1,2,figsize=(8.3,3.05),layout='constrained')
        line(ax[0],[v-1.5 for v in x],selected,'eligible_collateral_rac_count','Eligible non-revoked RACs','--s','tab:orange')
        line(ax[0],x,selected,'collateral_invalidated_rac_count','Observed version rejections',':D','tab:blue')
        line(ax[0],[v+1.5 for v in x],selected,'reauthentication_completed_count','Completed reauthentication','-o','tab:green')
        ax[0].set(xlabel='Logical holders',ylabel='RACs or holders (count)',title='Collateral impact',xticks=x)
        ax[0].legend(loc='upper left')
        line(ax[1],x,selected,'global_recovery_time_ms','Last legal holder recovery','-o','tab:green',.001)
        ax[1].set(xlabel='Logical holders',ylabel='Time from registry sync (s)',title='Read recovery',xticks=x)
        ax[1].legend(loc='upper left')
        export(fig,'reauth_scale')
    if b:
        hz=sorted({int(r['hz']) for r in b})
        selected=[[r for r in b if int(r['hz'])==f] for f in hz]
        fig,ax=plt.subplots(1,2,figsize=(8.3,3.05),layout='constrained')
        line(ax[0],hz,selected,'auth_latency_p95_ms','Reauthentication P95',':D','tab:blue',.001)
        line(ax[0],hz,selected,'global_recovery_p95_ms','Event recovery P95','-o','tab:green',.001)
        ax[0].set(xlabel='Revocations per minute',ylabel='Latency (s)',title='Reauthentication and recovery',xticks=hz)
        ax[0].legend(loc='best')
        line(ax[1],hz,selected,'on_time_availability','On-time legal reads','-o','tab:green',100)
        ax[1].set(xlabel='Revocations per minute',ylabel='Scheduled reads on time (%)',title='Service availability',xticks=hz)
        ax[1].legend(loc='best')
        export(fig,'reauth_frequency')
    if c:
        selected=[[r for r in c if r['backoff_ms']==delay] for delay in ('0','750')]
        fig,ax=plt.subplots(1,3,figsize=(8.8,2.95),layout='constrained')
        for axis,key,title,y,scale in zip(ax,
                ('peak_auth_arrivals_1s','auth_worker_queue_p95_ms','on_time_availability'),
                ('One-second authentication peak','Client reauthentication queue P95','On-time legal reads'),
                ('Requests (count)','Queue latency (s)','Scheduled reads on time (%)'),(1,.001,100)):
            line(axis,[0,1],selected,key,'Immediate vs. backoff',':D','tab:blue',scale)
            axis.set(title=title,ylabel=y,xticks=[0,1],xticklabels=['Immediate','Backoff'])
        export(fig,'reauth_mitigation')


def reports(out):
    events=load(out/'reauth_event_summary.csv')
    runs=load(out/'reauth_run_summary.csv')
    pilot=[r for r in runs if r['stage']=='pilot']
    pilot_events={r['run_id']:r for r in events if r['stage']=='pilot' and r['suite']=='single'}
    pilot_text=['# P5 Pilot 与正式配置','',
                'Pi 运行真实 CL/AnonCreds、签名和 PoP。每个逻辑 Holder 独立签发三类 VC 和 RAC。','',
                '| 规模 | 初始成功读取 | 有效 RAC | 实测附带拒绝 | 恢复的合法 Holder | 最早到期剩余（s） |',
                '|---:|---:|---:|---:|---:|---:|']
    for r in sorted(pilot_events.values(),key=lambda r:int(r['n'])):
        run=next(x for x in pilot if x['run_id']==r['run_id'])
        pilot_text.append(f'| {r["n"]} | {run["initial_read_success_count"]} | {r["active_rac_count_before_event"]} | '
                          f'{r["collateral_invalidated_rac_count"]} | {r["recovered_count"]} | '
                          f'{fmt(number(r,"remaining_ttl_min_ms")/1000 if number(r,"remaining_ttl_min_ms") is not None else None)} |')
    frequencies=[r for r in pilot if r['suite']=='frequency']
    pilot_text+=['','| 频率（次/min） | 持续时间（s） | 真实硬撤销 | 期内按时率 | TTL 触发重认证 | 注册表触发重认证 |',
                 '|---:|---:|---:|---:|---:|---:|']
    for r in frequencies:
        pilot_text.append(f'| {r["hz"]} | {r["duration"]} | {r["events"]} | '
                          f'{fmt(100*number(r,"on_time_availability"),2)}% | {r["ttl_reauth_attempt_count"]} | '
                          f'{r["registry_reauth_attempt_count"]} |')
    stress=next((r for r in frequencies if r['hz']=='6'),None)
    if stress:
        pilot_text+=['',f'高频 pilot 的认证延迟 P95 为 {fmt(number(stress,"auth_latency_p95_ms"))} ms。'
                     '据此将试验性随机退避上限设在单次认证延迟量级内。']
    pilot_text+=['','正式 E5-A 优先保留 10、50、100 三档。频率对照固定 10 个业务 Holder，'
                 '每 Holder 每秒安排 1 次读请求，期限 800 ms，4 个证明工作线程和 12 个访问工作线程。'
                 '频率运行要求在相同物理 Pi 维持连续负载。规模较大的连续频率结果需另测。'
                 'E5-C 将注册表触发的重认证随机延后 0–750 ms，以观测同一批重认证请求变稀与恢复变慢的权衡。'
                 '该最大退避值早于下一次 10 s 周期，并接近单设备单次认证的量级。正式各臂保持相同核心安全机制。']
    first=next((r for r in runs if r['stage']=='pilot_first_attempt' and r['n']=='100'),None)
    if first:
        pilot_text+=['','首次 100-Holder 接入运行签发 100 个 RAC，预检查成功读取 '
                    f'{first["initial_read_success_count"]} 次。'
                    '其中一条测试客户端在约 25 s 的初始化阶段后复用了已由空闲超时关闭的连接。'
                    'P5 修订为关闭已完成的元信息连接，并在使用长时间空闲的访问连接前重连。'
                    '首次试运行及 RemoteDisconnected 原样保存在原始表和执行日志中。']
    (out/'phase5_pilot_report_zh.md').write_text('\n'.join(pilot_text)+'\n',encoding='utf-8')
    a=[r for r in events if r['stage']=='formal' and r['suite']=='single']
    b=[r for r in runs if r['stage']=='formal' and r['suite']=='frequency']
    allfreq=[r for r in events if r['stage']=='formal' and r['suite']=='frequency']
    nformal=sum(r['stage']=='formal' for r in runs)
    text=['# RBVP-RAC 第五阶段集中重认证与服务可用性','',
          f'记录 {len(pilot)} 次 pilot 和 {nformal} 次正式运行。'
          '物理客户端为一台树莓派 4。不同 Holder 是同一设备上的独立真实密码学客户端。'
          '各逻辑 Holder 共享实验 holder 角色的 mTLS 传输证书，自身使用独立 Link Secret、凭证和会话密钥。'
          'Pi 与 Windows Gateway 通过有线局域网使用 TLS 1.3 双向认证。RM 与 Gateway 使用 Windows 回环 mTLS。'
          '在线硬撤销、签名发布、非撤销证明更新和 PoP 执行沿用 P3/P4。','',
          '## E5-A 单次撤销','',
          '| 逻辑 Holder | 独立运行 | 事件前有效 RAC（均值） | 实测附带失效 | 合法重认证完成 | 全局恢复均值（s） |',
          '|---:|---:|---:|---:|---:|---:|']
    scale_rows=[]
    for n in sorted({int(r['n']) for r in a}):
        g=[r for r in a if int(r['n'])==n]
        field=['active_rac_count_before_event','collateral_invalidated_rac_count',
               'reauthentication_completed_count','global_recovery_time_ms']
        values=[avg(g,k) for k in field]
        text.append(f'| {n} | {len(g)} | {fmt(values[0],1)} | {fmt(values[1],1)} | {fmt(values[2],1)} | '
                    f'{fmt(values[3]/1000 if values[3] is not None else None)} |')
        for key in (*field,'eligible_collateral_rac_count','isolated_recovery_throughput_per_s',
                    'authentication_mean_ms','authentication_queue_mean_ms','remaining_ttl_min_ms'):
            scale_rows.append({'logical_holders':n,'metric':key}|pooled(g,key,True))
    write_csv(out/'reauth_scale_summary.csv',scale_rows)
    denial=Counter(r['revoked_holder_reauth_reason'] for r in a)
    text+=['',f'正式 E5-A 被撤销者的重新认证结果为 {dict(denial)}。'
           f'合法会话的未恢复数共 {sum(int(r["unrecovered_count"]) for r in a)}。'
           '分母来自撤销触发时已签发、未过期且仍依赖旧版本的合法 RAC。'
           '实测附带失效以随后收到明确的旧版本拒绝为证据。初始时真正被撤销的 RAC 单列，'
           '与合法 Holder 的附带失效分开。','',
           '## E5-B 频率与 E5-C 有界退避','',
           '| 撤销频率（次/min） | 退避上限（ms） | 独立运行 | 按时率 | 重认证 P95（s） | 客户端排队 P95（s） | 1 秒峰值认证请求 |',
           '|---:|---:|---:|---:|---:|---:|---:|']
    pressure=[]
    for f,j in sorted({(int(r['hz']),int(r['backoff_ms'])) for r in b}):
        group=[r for r in b if (int(r['hz']),int(r['backoff_ms']))==(f,j)]
        vals=[avg(group,key) for key in ('on_time_availability','auth_latency_p95_ms','auth_worker_queue_p95_ms',
                                       'peak_auth_arrivals_1s')]
        text.append(f'| {f} | {j} | {len(group)} | {fmt(100*vals[0],2)}% | '
                    f'{fmt(vals[1]/1000 if vals[1] is not None else None)} | '
                    f'{fmt(vals[2]/1000 if vals[2] is not None else None)} | {fmt(vals[3],2)} |')
        pressure.append((f,j,group))
    text+=['','下表为每个配置的运行均值。频率基线没有撤销事件，因而没有事件后恢复 P95。','',
           '| 撤销频率（次/min） | 退避（ms） | 版本触发尝试数 | TTL 触发尝试数 | 事件恢复 P95（s） | 每秒完成重认证 | Gateway 峰值 CPU（单核为 100%） |',
           '|---:|---:|---:|---:|---:|---:|---:|']
    for f,j,g in pressure:
        vals=[avg(g,k) for k in ('registry_reauth_attempt_count','ttl_reauth_attempt_count','global_recovery_p95_ms',
                               'completed_per_s','cpu_gateway_peak_pct_one_core_basis')]
        text.append(f'| {f} | {j} | {fmt(vals[0],2)} | {fmt(vals[1],2)} | '
                    f'{fmt(vals[2]/1000 if vals[2] is not None else None)} | {fmt(vals[3])} | {fmt(vals[4],2)}% |')
    demand_count=sum(int(r['scheduled_demand_count']) for r in b)
    demand_observed=sum(int(r['observed_scheduled_rows']) for r in b)
    missing=sum(int(r['unrecovered_holder_event_count']) for r in b)
    overlaps=sum(int(r['event_overlap_count']) for r in b)
    text+=['',f'正式连续负载的预定合法访问总数为 {demand_count}，日志覆盖 {demand_observed} 条。'
           f'共记录 {len(allfreq)} 次在线撤销，其中 {overlaps} 次触发时上一事件仍有未恢复的 Holder。'
           f'按事件计有 {missing} 个受影响且到观测结束仍未恢复的 Holder 样本，逐条记录右删失下界。'
           '无撤销配置仍会因签名 TTL 到期触发重认证。重认证期间没有发出的需求也计入按时率分母。'
           '排队 P95 从认证工作提交到实际开始生成和交换证明，包含 E5-C 的受控退避。'
           '该退避在认证工作线程开始执行后等待，再生成证明，因此会占用该线程。'
           '服务端排队以收到完整请求至进入验证锁的同一 Windows 时钟差统计。','',
           '## 实测权衡','']
    by_config={(f,j):g for f,j,g in pressure}
    if all(k in by_config for k in ((0,0),(1,0),(6,0),(6,750))):
        first,once,fast,back=(by_config[k] for k in ((0,0),(1,0),(6,0),(6,750)))
        probabilities=[100*avg(group,'on_time_availability') for group in (first,once,fast,back)]
        fast_peak,back_peak=(avg(g,'peak_auth_arrivals_1s') for g in (fast,back))
        fast_queue,back_queue=(avg(g,'auth_worker_queue_p95_ms')/1000 for g in (fast,back))
        fast_recovery,back_recovery=(avg(g,'global_recovery_p95_ms')/1000 for g in (fast,back))
        text += [f'- 立即重认证下，无撤销、1 次/min、6 次/min 的按时率分别为 '
                 f'{probabilities[0]:.2f}%、{probabilities[1]:.2f}%、{probabilities[2]:.2f}%。'
                 f'6 次/min 相对无撤销下降 {probabilities[0]-probabilities[2]:.2f} 个百分点。',
                 f'- 6 次/min 下，退避将平均 1 秒峰值认证请求从 {fast_peak:.2f} 降至 {back_peak:.2f}，'
                 f'客户端排队 P95 从 {fast_queue:.3f} s 增至 {back_queue:.3f} s，'
                 f'事件全局恢复 P95 从 {fast_recovery:.3f} s 增至 {back_recovery:.3f} s。'
                 f'按时率从 {probabilities[2]:.2f}% 降至 {probabilities[3]:.2f}%。'
                 '该调度在降低峰值的同时推迟了业务恢复。',
                 '- Gateway 峰值 CPU 由每秒采样估计。配对差的 95% 区间包含零，'
                 '这三轮没有给出退避降低 Gateway 峰值 CPU 的证据。'
                 '当前 RTT、本机证明并行度与负载参数限制了可外推的范围。','']
    text+=[
           '## 统计与适用范围','',
           '访问每秒 1 次，低于原低风险 120 次/分钟约束。每个正式频率运行 140 s，'
           '间隔 60 s 或 10 s 的撤销使用不同、尚未撤销的目标状态 VC。没有等待上一次恢复再触发。'
           '业务 Holder 与连续撤销目标使用独立凭证。恢复时间由同步提交至第一条成功业务读取计算。'
           '连续负载以 1 s 探测粒度观测恢复，最后一次成功至首个恢复成功的读间隔也单列。'
           '丢失的观测只计右删失和异常，保留已完成样本的统计与其样本数。','',
           '报表包含 Mean、样本 SD、Median、最近秩 P95、Maximum。置信区间对独立运行进行精确百分位 bootstrap，'
           '不把同一次撤销内的 Holder 或访问当作独立重复。每组 3 次独立运行，区间为描述性证据。'
           '应用侧 P95 先按运行计算，再跨运行汇总。资源采样为进程级，RSS 峰值是整进程高水位。','',
           '## 可复用的审稿证据','',
           'Comment 4 可使用实测附带失效计数、全部合法设备的恢复时间、重复撤销下按时访问比例及缓解策略的权衡。'
           'Comment 7 可结合 P4 的实际暴露窗口与本阶段真实在线撤销后的可用性数据。'
           '本阶段覆盖一台物理 Pi 与同机 RM–Gateway 部署。工业控制时限、跨主机注册表同步与多设备群的实际容量需单独评估。'
           '论文正文未修改。']
    (out/'phase5_report_zh.md').write_text('\n'.join(text)+'\n',encoding='utf-8')
    if nformal:
        charts(out,events,runs)


def main():
    p=argparse.ArgumentParser()
    p.add_argument('output',type=Path)
    reports(p.parse_args().output)


if __name__=='__main__':
    main()
