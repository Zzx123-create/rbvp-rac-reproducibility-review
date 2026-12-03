"""Validate measured Pi files, summarize clustered samples, and render figures."""

import argparse
import csv
import hashlib
import itertools
import json
import math
import shutil
import statistics
from collections import Counter, defaultdict
from pathlib import Path

OPS = ('rbvp_generation','rbvp_verification','rac_issuance','rac_request_generation','rac_request_verification')
SCHEMES=('full_rbvp_each_access','adaptive_pop_dual')
ATTRS=(8,16,32,64,120)
LENGTHS=(1,5,10,20,50)
EN=dict(zip(OPS,('RBVP generation','RBVP verification','RAC issuance','RAC request generation','RAC request verification')))
NAMES={'full_rbvp_each_access':'Full RBVP per access','adaptive_pop_dual':'Adaptive PoP-RAC + dual revocation'}
RAW_NAMES=['pi_phase2_environment.json','pi_phase2_config.json','pi_regression_tests.json','pi_component_raw.csv',
           'pi_attribute_scaling_raw.csv','pi_session_raw.csv','pi_resource_usage.csv','pi_execution.log',
           'phase2_progress.json','pi_preflight.txt']


def read(path):
    if not path.is_file():
        return []
    with path.open(encoding='utf-8',newline='') as reader:
        return list(csv.DictReader(reader))


def load(path):
    return json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}


def csv_file(path,values):
    columns=list(dict.fromkeys(c for v in values for c in v))
    with path.open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=columns)
        w.writeheader()
        w.writerows(values)


def p95(numbers):
    if numbers:
        return sorted(numbers)[math.ceil(.95*len(numbers))-1]


def percentile_linear(numbers,p):
    a=sorted(numbers)
    pos=(len(a)-1)*p
    floor=math.floor(pos)
    return a[floor]+(pos-floor)*(a[min(floor+1,len(a)-1)]-a[floor])


def bounds(campaign, transform=lambda slots: statistics.mean(slots)):
    """Exact empirical bootstrap distribution over the five measured clusters."""
    if len(campaign)!=5:
        return None,None
    n=len(campaign)
    distribution=[transform([campaign[c] for c in draws]) for draws in itertools.product(range(n),repeat=n)]
    return percentile_linear(distribution,.025),percentile_linear(distribution,.975)


def validate_rows(rows, dimensions):
    keys=set()
    for row in rows:
        key=tuple(row[field] for field in ('campaign_id','phase','iteration',*dimensions))
        if key in keys:
            raise ValueError(f'Duplicate observation key {key}')
        keys.add(key)
        phase=row['phase']
        if phase not in ('sample','warmup') or not 1<=int(row['campaign_id'])<=5 or not 1<=int(row['iteration'])<=(5 if phase=='warmup' else 30):
            raise ValueError(f'Unexpected planned observation key {key}')
        if row['status']=='success':
            for metric in ('wall_ms','cpu_ms','process_peak_rss_kib'):
                num=float(row[metric])
                if not math.isfinite(num) or num<0:
                    raise ValueError(f'Non-finite or negative {metric} in {key}')


def summary_row(group):
    warm=[x for x in group if x['phase']=='warmup']
    samples=[x for x in group if x['phase']=='sample']
    good=[x for x in samples if x['status']=='success']
    per_round=defaultdict(list)
    for x in good:
        per_round[int(x['campaign_id'])].append(x)
    complete=(len(warm)==25 and all(x['status']=='success' for x in warm) and len(good)==150 and
              set(per_round)==set(range(1,6)) and all(len(x)==30 for x in per_round.values()))
    why=Counter(x['error'] for x in group if x['status']!='success')
    row={'planned_warmup_n':25,'warmup_observed_n':len(warm),'warmup_success_n':sum(r['status']=='success' for r in warm),
         'planned_sample_n':150,'sample_observed_n':len(samples),'sample_success_n':len(good),
         'sample_failure_n':sum(x['status']=='failure' for x in samples),'sample_skipped_n':sum(x['status']=='skipped' for x in samples),
         'campaigns_with_success_n':len(per_round),'status':'complete' if complete else 'partial' if group else 'not_run',
         'errors_json':json.dumps(why,ensure_ascii=False,sort_keys=True)}
    for metric in ('wall_ms','cpu_ms'):
        a=[float(x[metric]) for x in good]
        row |= {f'{metric}_mean':statistics.mean(a) if a else None,f'{metric}_sd':statistics.stdev(a) if len(a)>1 else None,
                f'{metric}_median':statistics.median(a) if a else None,f'{metric}_p95':p95(a)}
        campaign=[statistics.mean(float(x[metric]) for x in g) for _,g in sorted(per_round.items())] if complete else []
        low,high=bounds(campaign)
        row |= {f'{metric}_mean_ci95_lower':low,f'{metric}_mean_ci95_upper':high}
    row['cumulative_process_peak_rss_kib_max']=max((int(x['process_peak_rss_kib']) for x in good),default=None)
    return row,good


def component(raw,attribute=False):
    validate_rows(raw,('attrs_per_vc','operation'))
    indexed=defaultdict(list)
    for row in raw:
        attrs=int(row['attrs_per_vc'])
        if row['operation'] not in (OPS[:2] if attribute else OPS) or attrs not in (ATTRS if attribute else (8,)):
            raise ValueError('Unexpected component group')
        if int(row['total_attrs'])!=attrs*3 or int(row['disclosed_attrs'])!=9:
            raise ValueError('Attribute totals or the disclosure policy changed')
        indexed[attrs,row['operation']].append(row)
    result=[]
    for a in (ATTRS if attribute else (8,)):
        for op in (OPS[:2] if attribute else OPS):
            g=indexed[a,op]
            row,_=summary_row(g)
            result.append({'attrs_per_vc':a,'total_attrs':a*3,'disclosed_attrs':9,'operation':op,
                           'origin': 'E1_shared' if attribute and a==8 else 'E2_measured' if attribute else 'E1_measured'} | row)
    return result


def verify_reuse(component_raw,attribute_raw):
    def key(r):
        return tuple(r[s] for s in ('campaign_id','phase','iteration','attrs_per_vc','operation'))
    e1={key(r): r for r in component_raw if r['operation'] in OPS[:2]}
    e2={key(r): r for r in attribute_raw if r['attrs_per_vc']=='8'}
    for k,y in e2.items():
        x=e1.get(k)
        if x is None or any(x[col]!=y[col] for col in y if col!='sample_origin') or y['sample_origin']!='E1_reused_same_observation':
            raise ValueError('E2 8-attribute data is not identical to E1')
    return len(e1),len(e2)


def session(raw):
    validate_rows(raw,('scheme','access_count'))
    index=defaultdict(list)
    for row in raw:
        n,scheme=int(row['access_count']),row['scheme']
        if n not in LENGTHS or scheme not in SCHEMES:
            raise ValueError('Unexpected session group')
        reads=int(row['protected_reads'])
        if reads>n or (row['status']=='success' and reads!=n):
            raise ValueError('Session outcome violates equal protected-access counts')
        if row['status']=='success' and scheme==SCHEMES[0] and (int(row['rbvp_generations'])!=n or int(row['rac_issuances'])!=0):
            raise ValueError('Full RBVP baseline count differs from the original')
        index[n,scheme].append(row)
    final, paired=[] ,[]
    for n in LENGTHS:
        exact={}
        for scheme in SCHEMES:
            g=index[n,scheme]
            row,ok=summary_row(g)
            actual=[s for s in g if s['phase']=='sample']
            subsequent=[val for s in ok for val in json.loads(s['subsequent_wall_ms_json'])]
            for s in ok:
                if len(json.loads(s['subsequent_wall_ms_json']))!=n-1:
                    raise ValueError('Missing subsequent-access history')
            opportunity=len(actual)*n
            row |= {'protected_reads':sum(int(s['protected_reads']) for s in actual),'requested_reads':opportunity,
                    'access_success_rate':sum(int(s['protected_reads']) for s in actual)/opportunity if opportunity else None,
                    'mean_first_auth_ms':statistics.mean(float(s['first_auth_ms']) for s in ok) if ok else None,
                    'subsequent_access_n':len(subsequent),'median_subsequent_access_ms':statistics.median(subsequent) if subsequent else None,
                    'mean_subsequent_access_ms':statistics.mean(subsequent) if subsequent else None,'p95_subsequent_access_ms':p95(subsequent),
                    'rbvp_generations':sum(int(s['rbvp_generations']) for s in actual), 'rac_issuances':sum(int(s['rac_issuances']) for s in actual),
                    'renewal_attempts':sum(int(s['renewal_attempts']) for s in actual),'renewals':sum(int(s['renewals']) for s in actual)}
            final.append({'access_count':n,'scheme':scheme}|row)
            exact[scheme]={(int(s['campaign_id']),int(s['iteration'])):float(s['wall_ms']) for s in ok}
        comparable=sorted(set(exact[SCHEMES[0]])&set(exact[SCHEMES[1]]))
        b=[exact[SCHEMES[0]][k] for k in comparable]
        p=[exact[SCHEMES[1]][k] for k in comparable]
        per=defaultdict(list)
        for k,v,w in zip(comparable,b,p):
            per[k[0]].append((v,w))
        clusters=[tuple(map(statistics.mean,zip(*v))) for k,v in sorted(per.items())] if len(comparable)==150 else []

        def gain(v):
            return 100*(1-sum(x[1] for x in v)/sum(x[0] for x in v))

        lo,hi=bounds(clusters,gain)
        paired.append({'access_count':n,'matched_successful_sessions':len(comparable),'baseline_mean_ms':statistics.mean(b) if b else None,
                       'proposed_mean_ms':statistics.mean(p) if p else None,'local_latency_reduction_percent':gain(list(zip(b,p))) if b else None,
                       'paired_mean_reduction_ci95_lower':lo,'paired_mean_reduction_ci95_upper':hi})
    return final, paired


def make_plots(output,attributes,sessions,complete):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt

    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.labelsize':10,'axes.titlesize':12,
                         'legend.fontsize':8,'pdf.fonttype':42,'svg.fonttype':'none'})
    mean,lo,hi='wall_ms_mean','wall_ms_mean_ci95_lower','wall_ms_mean_ci95_upper'

    def data(rows,key,value):
        return [r for r in rows if r[key]==value and r[mean] is not None]

    def line(ax,group,x,label,**style):
        if not group:
            return
        has_intervals=[r for r in group if r[lo] is not None and r[hi] is not None]
        if len(has_intervals)==len(group):
            ax.errorbar([r[x] for r in group],[r[mean] for r in group],
                        yerr=[[max(0,r[mean]-r[lo]) for r in group],[max(0,r[hi]-r[mean]) for r in group]],
                        capsize=3, label=label, **style)
        else:
            ax.plot([r[x] for r in group],[r[mean] for r in group],label=label,**style)
            if has_intervals:
                ax.errorbar([r[x] for r in has_intervals],[r[mean] for r in has_intervals],
                            yerr=[[max(0,r[mean]-r[lo]) for r in has_intervals],
                                  [max(0,r[hi]-r[mean]) for r in has_intervals]],
                            fmt='none',color=style['color'],capsize=3)

    def legend_or_empty(ax):
        if ax.get_legend_handles_labels()[0]:
            ax.legend(loc='upper left',frameon=True)
        else:
            ax.text(.5,.5,'Measurements pending',ha='center',va='center',transform=ax.transAxes)

    def label_incomplete(fig,rows):
        if not all(r['status']=='complete' for r in rows):
            fig.text(.99,.01,'Provisional data',ha='right',va='bottom',fontsize=8)

    def save(fig,basename):
        fig.tight_layout()
        for ext in ('pdf','svg'):
            fig.savefig(output/f'{basename}.{ext}')
        fig.savefig(output/f'{basename}_preview.png',dpi=165)
        plt.close(fig)

    # Follow the original plot_attribute_scaling layout and Matplotlib colors.
    attribute_figure, ax=plt.subplots(figsize=(7.5,4.8))
    for op,color in zip(OPS[:2],('#1f77b4','#ff7f0e')):
        line(ax,data(attributes,'operation',op),'total_attrs',EN[op],color=color,marker='o',linestyle='-')
    ax.set_title('RBVP attribute scaling')
    ax.set_xlabel('Total attributes across three VCs')
    ax.set_ylabel('Latency (ms)')
    ax.set_xticks([3*v for v in ATTRS])
    legend_or_empty(ax)
    label_incomplete(attribute_figure,attributes)
    save(attribute_figure,'pi_attribute_scaling')

    # Match Fig. 3: linear full-range and zoom panels, original scheme styles.
    session_figure,axes=plt.subplots(1,2,figsize=(13,5.2),sharex=True)
    styles={SCHEMES[0]:{'color':'#2ca02c','marker':'o','linestyle':'-','zorder':1},
            SCHEMES[1]:{'color':'#1f77b4','marker':'D','linestyle':':','zorder':4}}
    for ax,schemes,title in ((axes[0],SCHEMES,'Both schemes'),
                             (axes[1],SCHEMES[1:],'RBVP-RAC (zoomed scale)')):
        for scheme in schemes:
            line(ax,data(sessions,'scheme',scheme),'access_count',NAMES[scheme],linewidth=1.8,
                 markersize=5,**styles[scheme])
        ax.set_title(title)
        ax.set_xlabel('Total accesses per session')
        ax.set_ylabel('Processing latency (ms)')
        ax.set_xticks(LENGTHS)
        legend_or_empty(ax)
    axes[0].set_ylim(bottom=0)
    proposed=data(sessions,'scheme',SCHEMES[1])
    if proposed:
        lower=min(r[lo] if r[lo] is not None else r[mean] for r in proposed)
        upper=max(r[hi] if r[hi] is not None else r[mean] for r in proposed)
        padding=max((upper-lower)*.10,abs(upper)*.002,1e-9)
        axes[1].set_ylim(max(0.0,lower-padding),upper+padding)
    session_figure.suptitle('Fair session baseline comparison')
    label_incomplete(session_figure,sessions)
    save(session_figure,'pi_session_latency')


def m(x,places=3):
    return f'{x:.{places}f}' if x is not None else '—'


def table_components(output,results):
    body=['# Raspberry Pi 4 local component processing','',
          '| Operation | n | Mean (ms) | SD (ms) | Median (ms) | P95 (ms) | 95% CI for mean (ms) | Mean CPU (ms) |',
          '|---|---:|---:|---:|---:|---:|---:|---:|']
    for r in results:
        ci = f'{m(r["wall_ms_mean_ci95_lower"])}–{m(r["wall_ms_mean_ci95_upper"])}' if r['wall_ms_mean_ci95_lower'] is not None else '—'
        body.append(f'| {EN[r["operation"]]} | {r["sample_success_n"]} | {m(r["wall_ms_mean"])} | {m(r["wall_ms_sd"])} | {m(r["wall_ms_median"])} | {m(r["wall_ms_p95"])} | {ci} | {m(r["cpu_ms_mean"])} |')
    body+=['','Each credential contains eight attributes. The three credentials disclose nine attributes in total. Timing is local to a single host. Intervals resample whole rounds.']
    if not all(r['status']=='complete' for r in results):
        body+=['','Provisional data. Do not use to report completed formal measurements.']
    (output/'pi_component_performance_table.md').write_text('\n'.join(body)+'\n',encoding='utf-8')


def write_report(output,received,progress,regression,env,comp,attr,sess,paired,resources,counts):
    finished=progress.get('status')=='completed'
    complete=finished and regression.get('status')=='passed' and all(r['status']=='complete' for r in comp+attr+sess) and counts==(350,350)
    status='通过并完成' if complete else f'未完成或待验收（远端状态 `{progress.get("status","未读取")}`）'
    hw=env.get('start',{}); last=env.get('end',{})
    temps=[float(r['temperature_c']) for r in resources if r.get('temperature_c')]
    frees=[int(r['available_disk_bytes']) for r in resources if r.get('available_disk_bytes')]
    resources_summary=[]
    for key in ('crypto_environment_init_including_registry','registry_init_create_calls_subset','credential_issuance_2_holders'):
        g=[float(r['wall_ms']) for r in resources if r['point']==key and r['status']=='success' and r['suite']!='regression']
        resources_summary.append(f'| `{key}` | {len(g)} | {m(statistics.mean(g)) if g else "—"} |')
    rs=[r for r in resources if r.get('process_peak_rss_kib')]
    maxrss=max((int(r['process_peak_rss_kib']) for r in rs),default=0)
    reg_text='、'.join(f'{r["test"]}（{"通过" if r["passed"] else "未通过"}）' for r in regression.get('tests',[])) or '无记录'
    status_rows=[]
    for label,groups in [('E1',comp),('E2',attr),('E3',sess)]:
        status_rows.append(f'| {label} | {sum(r["status"]=="complete" for r in groups)}/{len(groups)} | {sum(r["sample_success_n"] for r in groups)} | {sum(r["sample_failure_n"] for r in groups)} | {sum(r["sample_skipped_n"] for r in groups)} |')
    paired_text='\n'.join(f'| {r["access_count"]} | {r["matched_successful_sessions"]} | {m(r["baseline_mean_ms"])} | {m(r["proposed_mean_ms"])} | {m(r["local_latency_reduction_percent"],2)} | {m(r["paired_mean_reduction_ci95_lower"],2)} 至 {m(r["paired_mean_reduction_ci95_upper"],2)} |' for r in paired)
    text=f'''# RBVP-RAC 树莓派第二阶段本地性能实验报告

**状态：{status}。** 运行对象为阶段一中逐文件校验一致的原论文 V4.1.0。Pi 通过真实 AnonCreds CL 证明及非撤销证明、真实 Ed25519 和原始 PDP/PEP 完成路径。测量范围为单 Pi 本地处理，未包含 TLS、实际网络、远程注册表同步、外部传感器 I/O 或风险检测器执行。下表中的本地收益只适用于明确的工作负载与边界。

## 设备、环境与完整性

板卡 {hw.get('board_model','未记录')}，系统架构 {hw.get('machine','未记录')}。Python {hw.get('python','未记录').split()[0]}，AnonCreds {hw.get('packages',{}).get('anoncreds','未记录')}，Cryptography {hw.get('packages',{}).get('cryptography','未记录')}。原 `paper.json` SHA-256 为 `8c194589bf2c786a9028d54e27ef0b208320ab3453a256d4434cc4942e172147`，原文件清单 SHA-256 为 `6fc808b8005163d9f7b0d20add935178f698c8ae2d6dbba71cb33161365036f2`。机器、时钟、存储和依赖的实际快照见 `pi_phase2_environment.json`。未关闭后台服务，预检发现 VS Code 相关进程，`pi_preflight.txt` 保留快照。逐轮和逐次资源采样见 `pi_resource_usage.csv`。

盘空间守卫为 64 MiB，可用空间低于该值时终止，保留原文件。环境快照内有内存、Swap、各核频率和降频标志。当前记录的最低可用盘空间 {m(min(frees)/2**20,1) if frees else '—'} MiB，温度范围 {m(min(temps),1) if temps else '—'}–{m(max(temps),1) if temps else '—'} °C，进程高水位 RSS 最大 {m(maxrss/1024,2) if maxrss else '—'} MiB。结束降频读数 `{last.get('throttling',{}).get('stdout') or '尚未取得'}`。RSS 是各工作进程从启动至采样时的累积峰值，包含凭证准备，不代表各操作独占内存。

## 功能与计时边界

回归结果：{reg_text}。过期测试等待真实时钟跨过已签发 RAC 的到期时刻。旧注册表版本测试在隔离凭证环境真实撤销一个控制 Holder，并检查另一个 Holder 旧 RAC 的保守重认证结果。回归单独运行，不混入正式样本。

两个 Holder 的凭证基础设施按原组件实验配置建立，使用 Holder 0 完成测试。三类 VC（ID、Cap、Sta）均含相同数量的模式属性，各披露 2、4、3 项，共 9 项。注册表容量 1000，延续原实验的 3 个注册表及非撤销验证。固定初始风险 1000 bp 与原组件和会话基线相同。历史风险项的论文系数 α=0.4，代码的当前观测系数为 `eta=0.6`。阈值 0.30、0.60、0.80。授权 TTL 使用 Tmin=5 s、Tmax=60 s、β=2 的二次幂函数与系统真实时钟。

- E1 计时边界对应原 `component_benchmark()`。生成挑战和构建 PDP、设备会话及 PEP 均在相应单操作计时之外。原调用、非撤销证明、签名和默认请求正文保持一致。
- E2 仅改变每张 VC 的模式属性数，三张证书分别共 24、48、96、192、360 项。8 属性档复用同一批 E1 原始观察，其他档单独实际测量。源数据逐字段相等核对的 E1 关联行与 E2 复用行分别为 {counts[0]}、{counts[1]}。
- E3 复用原会话边界，包含本地序列化、认证、授权及同样的内存测试资源读取。基线每次做完整 RBVP，所提方案首次凭 PDP 决策读取并签 RAC，随后由 PEP 核查真实令牌与 PoP 后读取。收到过期或版本变更重认证要求时，走真实 RBVP、签发和门控重试，并记录续期；一次访问最多重试一次。成功会话必须完成同样的 N 次受保护读取。任何失败保留，并单独计入失败率。

离线阶段另行计时。初始化总计包含注册表子项。注册表子项是原三个 `RevocationRegistryDefinition.create` 和三个 `RevocationStatusList.create` 调用时间之和，和初始化总计重叠。凭证签发以原 `issue_holders(2)` 单独计时。下表汇总不同配置的完成记录，仅用于定位准备开销。按属性的精确分组保留在 CSV。

| 离线计时项 | 观测数 | 平均墙钟 ms |
|---|---:|---:|
{chr(10).join(resources_summary)}

## 采集结果与统计

每个配置五个独立轮次（新进程和新签凭证），轮内预热 5 次、正式 30 次。保留所有预热、失败、跳过与错误。正式描述性统计仅用成功样本，SD 用样本标准差。P95 采用 nearest-rank `x[ceil(0.95 n)]`（一基索引）。均值的 95% CI 以五个轮次为重采样单位，枚举相同概率的 5⁵=3125 种有放回抽样，取线性插值的 2.5% 与 97.5% 分位。E3 收益对成功的相同轮次和迭代配对，并在重采样时保留配对；仅五轮完全时给 CI。五轮提供的区间仍可能不稳定。预热或数据不完整的分组不用于论文结论。

| 实验 | 完整分组 | 正式成功行 | 失败行 | 跳过行 |
|---|---:|---:|---:|---:|
{chr(10).join(status_rows)}

组件表 `pi_component_performance_table.md`，属性图 `pi_attribute_scaling.pdf`，会话图 `pi_session_latency.pdf`。两图另有 SVG。误差线为按轮重采样的均值 95% CI。会话图沿用原稿的线性双面板格式：左侧为两种实测方案的全量级对比，右侧放大 RBVP-RAC 曲线。两种方案保留原稿使用的线型、颜色和点型。

| 会话总访问数 | 配对成功会话 | 完整 RBVP 总时延 ms | RBVP-RAC 总时延 ms | 本地降幅 % | 95% CI % |
|---:|---:|---:|---:|---:|---:|
{paired_text}

异常审计以原始 CSV 的 `status`、`error` 字段和 `pi_execution.log` 为准。看到完整标签前，不将当前结果写为已完成的论文正式实验。第二阶段结束时停止，不启动端到端、暴露窗口或集中重认证测量。
'''
    if complete:
        by_op={x['operation']:x for x in comp}
        fifty=next(x for x in paired if x['access_count']==50)
        text += f'''
## Section 6.2.4 可用英文表述

> We evaluated local authorization on a Raspberry Pi 4 Model B using the unchanged RBVP-RAC prototype, AnonCreds 0.2.3 and Cryptography 46.0.3. Each configuration comprised five independently initialized rounds, with five warm-up trials and 30 measured trials per round. With eight schema attributes per credential and nine disclosed attributes across the three credentials, mean RBVP generation and verification took {m(by_op['rbvp_generation']['wall_ms_mean'],2)} and {m(by_op['rbvp_verification']['wall_ms_mean'],2)} ms, respectively. Mean RAC request generation and verification took {m(by_op['rac_request_generation']['wall_ms_mean'])} and {m(by_op['rac_request_verification']['wall_ms_mean'])} ms. For 50 protected reads, mean complete-session latency was {m(fifty['baseline_mean_ms'],2)} ms for full RBVP per access and {m(fifty['proposed_mean_ms'],2)} ms for RBVP-RAC, corresponding to a {m(fifty['local_latency_reduction_percent'],2)}% reduction under this local workload. All timing values exclude TLS, network transit and remote registry synchronization. The confidence intervals account for repeated observations within an experimental round by resampling entire rounds.
'''
    (output/'pi_phase2_report_zh.md').write_text(text,encoding='utf-8')
    return complete


def main(received,output):
    output.mkdir(parents=True,exist_ok=True)
    for name in RAW_NAMES:
        if (received/name).is_file():
            shutil.copyfile(received/name,output/name)
    env=load(received/'pi_phase2_environment.json')
    if env.get('start',{}).get('machine')!='aarch64':
        raise RuntimeError('No verified ARM64 data in the received environment')
    progress=load(received/'phase2_progress.json')
    regression=load(received/'pi_regression_tests.json')
    measured=read(received/'pi_component_raw.csv')
    scaled=read(received/'pi_attribute_scaling_raw.csv')
    raw_sessions=read(received/'pi_session_raw.csv')
    resources=read(received/'pi_resource_usage.csv')
    reuse=verify_reuse(measured,scaled)
    comps=component(measured)
    attrs=component(scaled,True)
    sess,paired=session(raw_sessions)
    for name,vals in [('pi_component_summary.csv',comps),('pi_attribute_scaling_summary.csv',attrs),
                      ('pi_session_summary.csv',sess),('pi_session_paired_comparison.csv',paired)]:
        csv_file(output/name,vals)
    complete=write_report(output,received,progress,regression,env,comps,attrs,sess,paired,resources,reuse)
    table_components(output,comps)
    make_plots(output,attrs,sess,complete)
    hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(output.iterdir()) if p.is_file() and p.name!='SHA256SUMS'}
    (output/'SHA256SUMS').write_text(''.join(f'{digest}  {name}\n' for name,digest in hashes.items()),encoding='utf-8')
    print(json.dumps({'complete':complete,'phase2_state':progress.get('status'),'raw_rows':[len(measured),len(scaled),len(raw_sessions)],
                      'fully_sampled_groups':[sum(x['status']=='complete' for x in group) for group in (comps,attrs,sess)]},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('received',type=Path)
    p.add_argument('output',type=Path)
    a=p.parse_args()
    main(a.received,a.output)
