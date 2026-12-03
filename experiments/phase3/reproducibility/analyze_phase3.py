"""Summarize real Pi/Windows measurements and generate manuscript-style figures."""

import argparse
import csv
import hashlib
import itertools
import json
import math
import re
import shutil
import statistics as st
from collections import Counter,defaultdict
from pathlib import Path

SCHEMES=('full_rbvp_each_access','adaptive_pop_dual')
MODES=('cold','warm')
LENGTHS=(1,5,10,20,50)
LABELS=('Full RBVP per access','Adaptive PoP-RAC + dual revocation')
KEYS=('campaign_id','phase','iteration','connection_mode','scheme','access_count')


def read(path):
    with path.open(encoding='utf8',newline='') as f:return list(csv.DictReader(f))


def load(path):return json.loads(path.read_text(encoding='utf-8'))


def write(path,rows):
    fields=list(dict.fromkeys(k for row in rows for k in row))
    with path.open('w',newline='',encoding='utf-8') as f:
        wr=csv.DictWriter(f,fieldnames=fields);wr.writeheader();wr.writerows(rows)


def quantile(vals,p):
    a=sorted(vals);v=(len(a)-1)*p;i=math.floor(v)
    return a[i]+(a[min(i+1,len(a)-1)]-a[i])*(v-i)


def ci_rounds(groups,measure=lambda x:st.mean(x)):
    if len(groups)!=5:return None,None
    distribution=[measure([groups[i] for i in draw]) for draw in itertools.product(range(5),repeat=5)]
    return quantile(distribution,.025),quantile(distribution,.975)


def metrics(pairs,label,permit_ci):
    numbers=[x for _,x in pairs]
    buckets=defaultdict(list)
    for round_no,value in pairs:
        if not math.isfinite(value) or value<0:raise ValueError(f'Invalid measured {label}: {value}')
        buckets[round_no].append(value)
    clusters=[st.mean(v) for _,v in sorted(buckets.items())] if permit_ci else []
    lo,hi=ci_rounds(clusters)
    values=[len(numbers),st.mean(numbers) if numbers else None,st.stdev(numbers) if len(numbers)>1 else None,
            st.median(numbers) if numbers else None,sorted(numbers)[math.ceil(.95*len(numbers))-1] if numbers else None,lo,hi]
    return {f'{label}_{k}':v for k,v in zip(('n','mean','sd','median','p95','mean_ci95_lower','mean_ci95_upper'),values)}


def key(row):return tuple(row[k] for k in KEYS)


def summarize_sessions(raw,rpc,handshake):
    by=defaultdict(list);hs=defaultdict(list);calls=defaultdict(list);seen=set()
    for row in rpc:calls[key(row)].append(row)
    for row in handshake:hs[key(row)].append(row)
    for r in raw:
        k=key(r)
        if k in seen:raise ValueError('Duplicate session key '+str(k))
        seen.add(k)
        n=int(r['access_count']);successful=r['session_status']=='success'
        if successful:
            m=r['connection_mode'];b1=r['scheme']==SCHEMES[0]
            if int(r['protected_reads'])!=n or len(json.loads(r['subsequent_access_ms_json']))!=n-1:
                raise ValueError('Protected read count differs from the target')
            conn_before=(int(r['tls_handshakes_before_session']),int(r['tls_handshakes_within_session']))
            if conn_before!=((0,1) if m=='cold' else (1,0)) or len(hs[k])!=1 or any(x['tls_session_reused']!='False' for x in hs[k]):
                raise ValueError(f'Cold/reuse connection boundary mismatch for {k}')
            if sum(int(v[x] or 0) for v in calls[k] if v['within_session']=='True'
                   for x in ('app_request_json_bytes','app_response_json_bytes')) != int(r['app_json_bytes_session']):
                raise ValueError(f'Octet accounting mismatch for {k}')
            if b1 and (int(r['client_rbvp_generations'])!=n or int(r['server_rbvp_verifications_acknowledged'])!=n or
                       int(r['server_rac_issuances_acknowledged'])!=0):
                raise ValueError(f'Full-RBVP baseline counters are inconsistent: {k}')
            if not b1 and (int(r['client_rbvp_generations'])!=1+int(r['renewals']) or
                           int(r['server_rbvp_verifications_acknowledged'])!=1+int(r['renewals']) or
                           int(r['server_rac_issuances_acknowledged'])!=1+int(r['renewals'])):
                raise ValueError(f'Token baseline counters are inconsistent: {k}')
        if r['phase']!='pilot':by[r['connection_mode'],r['scheme'],n].append(r)
    result=[]
    for mode,scheme,n in itertools.product(MODES,SCHEMES,LENGTHS):
        g=by[mode,scheme,n]; sample=[r for r in g if r['phase']=='sample']; ok=[r for r in sample if r['session_status']=='success']
        warm=[r for r in g if r['phase']=='warmup']
        rounds=Counter(int(r['campaign_id']) for r in ok)
        complete=(rounds=={i:30 for i in range(1,6)} and len(warm)==25 and all(r['session_status']=='success' for r in warm))
        errors=Counter(r['error'] for r in g if r['session_status']!='success')
        row={'connection_mode':mode,'scheme':scheme,'access_count':n,'status':'complete' if complete else 'incomplete',
             'warmups_observed':len(warm),'formal_n':len(sample),'session_success_n':len(ok),'session_failure_n':len(sample)-len(ok),
             'protected_reads':sum(int(r['protected_reads']) for r in sample),'planned_reads':150*n,
             'failed_rpc_n':sum(int(r['failed_rpc_n']) for r in sample),'errors_json':json.dumps(errors,ensure_ascii=False)}
        for field in ('client_rbvp_generations','server_rbvp_verifications_acknowledged','server_rac_issuances_acknowledged',
                      'renewal_attempts','renewals'):
            row[field]=sum(int(r[field]) for r in sample)
        for field in ('complete_session_ms','first_auth_and_read_ms','app_json_bytes_session','client_cpu_ms'):
            row |= metrics([(int(r['campaign_id']),float(r[field])) for r in ok],field,complete)
        later=[(int(r['campaign_id']),v) for r in ok for v in json.loads(r['subsequent_access_ms_json'])]
        row |= metrics(later,'subsequent_access_ms',complete)
        result.append(row)
    return result,by


def paired_index(by):
    out=[]
    for mode,n in itertools.product(MODES,LENGTHS):
        sets=[]
        for name in SCHEMES:
            sets.append({(int(r['campaign_id']),int(r['iteration'])):float(r['complete_session_ms'])
                         for r in by[mode,name,n] if r['phase']=='sample' and r['session_status']=='success'})
        common=sorted(set(sets[0])&set(sets[1]));v=[(sets[0][k],sets[1][k]) for k in common];b=defaultdict(list)
        for (r,_),pair in zip(common,v):b[r].append(pair)
        def gain(a):return 100*(1-sum(y for _,y in a)/sum(x for x,_ in a))
        clusters=[tuple(map(st.mean,zip(*run))) for _,run in sorted(b.items())] if len(v)==150 else []
        lo,hi=ci_rounds(clusters,gain)
        out.append({'connection_mode':mode,'access_count':n,'matched_sessions':len(v),
                    'baseline_ms':st.mean(x for x,_ in v) if v else None,'proposed_ms':st.mean(y for _,y in v) if v else None,
                    'reduction_percent':gain(v) if v else None,'mean_reduction_ci95_lower':lo,'mean_reduction_ci95_upper':hi})
    return out


def summarize_tls(raw):
    result=[]
    for mode in MODES:
        aa=[r for r in raw if r['phase']=='sample' and r['connection_mode']==mode]
        ok=[r for r in aa if r['status']=='success'];complete=(len(ok)==1500 and len(aa)==1500)
        result.append({'connection_mode':mode,'attempts':len(aa),'success':len(ok),'failures':len(aa)-len(ok),
                       'tls_resume_count':sum(r['tls_session_reused']=='True' for r in ok)}|
                      metrics([(int(r['campaign_id']),float(r['tcp_connect_ms'])) for r in ok],'tcp_connect_ms',complete)|
                      metrics([(int(r['campaign_id']),float(r['tls_handshake_ms'])) for r in ok],'tls_handshake_ms',complete))
    return result


def figures(output,summary):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.labelsize':10,'axes.titlesize':12,
                         'legend.fontsize':8,'pdf.fonttype':42,'svg.fonttype':'none'})
    y='complete_session_ms_mean';lo=y+'_ci95_lower';hi=y+'_ci95_upper'
    styles=({'color':'#2ca02c','marker':'o','linestyle':'-','zorder':1},
            {'color':'#1f77b4','marker':'D','linestyle':':','zorder':4})
    for mode in MODES:
        fig,axes=plt.subplots(1,2,figsize=(13,5.2),sharex=True)
        groups=[[r for r in summary if r['connection_mode']==mode and r['scheme']==name and r[y] is not None] for name in SCHEMES]
        for axis,indices,title in ((axes[0],range(2),'Both schemes'),(axes[1],(1,),'RBVP-RAC (zoomed scale)')):
            for j in indices:
                g=groups[j]
                if not g:continue
                xx=[r['access_count'] for r in g];yy=[r[y] for r in g]
                if all(r[lo] is not None for r in g):
                    axis.errorbar(xx,yy,yerr=[[r[y]-r[lo] for r in g],[r[hi]-r[y] for r in g]],capsize=3,
                                  markersize=5,linewidth=1.8,label=LABELS[j],**styles[j])
                else:
                    axis.plot(xx,yy,markersize=5,linewidth=1.8,label=LABELS[j],**styles[j])
            axis.set_title(title);axis.set_xlabel('Total accesses per session');axis.set_ylabel('End-to-end session latency (ms)')
            axis.set_xticks(LENGTHS)
            if axis.get_legend_handles_labels()[0]:axis.legend(loc='upper left')
        axes[0].set_ylim(bottom=0)
        if groups[1]:
            lower=min(r[lo] if r[lo] is not None else r[y] for r in groups[1]);upper=max(r[hi] if r[hi] is not None else r[y] for r in groups[1]);pad=max(.1*(upper-lower),.002*abs(upper))
            axes[1].set_ylim(max(0,lower-pad),upper+pad)
        fig.suptitle('Networked session comparison — '+('cold TLS start' if mode=='cold' else 'reused TLS connection'))
        if any(r['connection_mode']==mode and r['status']!='complete' for r in summary):
            fig.text(.99,.01,'Incomplete measurements',ha='right',fontsize=8)
        fig.tight_layout()
        for ext in ('pdf','svg'):fig.savefig(output/f'network_session_{mode}.{ext}')
        fig.savefig(output/f'network_session_{mode}_preview.png',dpi=165)
        plt.close(fig)


def f(value,digits=3):return f'{value:.{digits}f}' if value is not None else '—'


def publish(received,output):
    output.mkdir(parents=True,exist_ok=True)
    for path in received.iterdir():
        if path.is_file():shutil.copyfile(path,output/path.name)
    env=load(received/'network_environment.json');cfg=load(received/'network_config.json');progress=load(received/'network_progress.json')
    test=load(received/'network_functional_tests.json');raw=read(received/'network_session_raw.csv');rpcs=read(received/'network_request_raw.csv')
    handshakes=read(received/'network_handshake_raw.csv');rt=read(received/'network_rtt_raw.csv');raw_ping=load(received/'network_icmp_ping.json')
    if env['client_start']['machine']!='aarch64' or not env['gateway']['os'].startswith('Windows') or env['gateway']['observed_client_ip']!=cfg['expected_client_ipv4']:
        raise RuntimeError('Actual Pi-to-Windows topology is unverified')
    result,by=summarize_sessions(raw,rpcs,handshakes);paired=paired_index(by);tls=summarize_tls(handshakes)
    rtt_measured=[(int(x['campaign_id']),float(x['rtt_ms'])) for x in rt if x['status']=='success']
    rtt_summary=metrics(rtt_measured,'mtls_echo_ms',len(rtt_measured)==50)
    icmp=[float(x) for x in re.findall(r'\btime=([\d.]+)\s*ms',raw_ping.get('stdout',''))]
    complete=bool(test['passed'] and progress['status']=='completed' and len(raw)==3504 and all(x['status']=='complete' for x in result))
    for name,rows in [('network_session_summary.csv',result),('network_session_paired.csv',paired),('network_handshake_summary.csv',tls),('network_rtt_summary.csv',[rtt_summary])]:
        write(output/name,rows)
    figures(output,result)
    t=env['verified_tls']; gw=env['gateway']; before,after=env['client_start'],env.get('client_end',{})
    blocks='\n'.join(f'| {r["connection_mode"]} | {r["access_count"]} | {r["matched_sessions"]} | {f(r["baseline_ms"],2)} | {f(r["proposed_ms"],2)} | {f(r["reduction_percent"],2)} | {f(r["mean_reduction_ci95_lower"],2)}–{f(r["mean_reduction_ci95_upper"],2)} |' for r in paired)
    tls_rows='\n'.join(f'| {r["connection_mode"]} | {r["success"]}/{r["attempts"]} | {f(r["tcp_connect_ms_mean"])} | {f(r["tls_handshake_ms_mean"])} | {f(r["tls_handshake_ms_p95"])} | {r["tls_resume_count"]} |' for r in tls)
    fail_sessions=sum(x['session_failure_n'] for x in result);fail_rpc=sum(x['failed_rpc_n'] for x in result)
    reads=sum(x['protected_reads'] for x in result)
    icmp_text=(f'{len(icmp)} 次实际 ICMP 回包，均值 {f(st.mean(icmp))} ms。' if icmp else '未取得可解析的 ICMP RTT。原始 ping 退出状态和输出保留。')
    case='第三阶段完成' if complete else '第三阶段未完整通过，请勿当作正式结果'
    report=f'''# RBVP-RAC 第三阶段网络端到端实验

**{case}。** 双机均在实际以太网中。树莓派 {before.get('board_model','—')}（`{gw['observed_client_ip']}`）生成持有者证明与签名，Windows 网关在 `{env['server_address']}` 完成 Verifier、PDP、PEP 与受保护读取。Windows 端使用原 Issuer 启动前签发测试凭证，Revocation Manager 和网关分属不同进程，通过 Windows 回环 mTLS 传递签名注册表。该拓扑实际测量 Pi↔Windows 的 TCP、mTLS、应用请求往返与密码计算。它未使用跨主机 RM、多 PEP 同步或生产账本。

| 核对项 | 记录 |
|---|---|
| Pi 和 Windows | `{before['machine']}` / {before['python'].split()[0]}；{gw['os']} / Python {gw['python']} |
| 两端密码库 | AnonCreds {before['packages']['anoncreds']} / {gw['packages']['anoncreds']}；Cryptography {before['packages']['cryptography']} / {gw['packages']['cryptography']} |
| TLS | {t['version']}，{t['cipher']}；服务端接收客户端证书，客户端验证服务端证书链和 IP SAN |
| 启止 UTC | {env['measurement_start_utc']} 至 {env.get('measurement_end_utc','—')} |
| Pi 可用盘 | 启动 {before['disk_bytes']['free']/2**20:.1f} MiB，结束 {after.get('disk_bytes',{}).get('free',0)/2**20:.1f} MiB，低于 96 MiB 停止 |
| 阶段一源码清单 | `{env['sha256_original_manifest']}` |

## 协议与测量边界

原 V4.1.0 `src/` 和正式配置通过原始 SHA 清单后导入。网络封装全部放在独立目录，没有覆盖阶段一、二文件。因 V4.1.0 的 Ed25519 PoP 转录绑定 AnonCreds 证明的原始 JSON 字节，Wire 适配层把该字符串逐字节携带。接收端严格解析 JSON、拒绝重复键、检查原生库重序列化的结构等价性，并让原 Rust AnonCreds 对象执行实际证明与非撤销验证。原验证器的签名摘要、上下文、挑战消费、TTL、请求重放检查与注册表版本检查保持。首个 `/auth` 在授权后返回与后续 `/access` 一致的测试资源内容，同时按方案签发 RAC 或直接返回。重认证签发时不提前读取；新 RAC 通过 PEP 后重试同一次读取。风险评分使用原基线低风险上下文，没有把数据集推理或动态风险事件当作在线开销。

使用持久 HTTP/1.1 和一致的 JSON 读取。冷连接每会话从新 TCP+mTLS 开始，第一次挑战包含建连，后续请求复用该连接。暖连接在计时前完成新 mTLS 与一次已认证 echo，正式会话复用连接。两个方案在各自模式使用相同策略。连接中断及额外重连会记为异常，不在两个模式间转移样本。TCP 建连和 TLS 握手分别计量。应用字节是已发送请求和收到响应的 JSON 正文八位字节数，不包含 HTTP 头、TLS 记录、TCP/IP 报头或重传。没有抓取实际链路字节，所以未报告实际网络流量。

RM 在每次挑战前查询，网关另以 {gw['registry_poll_s']} s 间隔同步签名状态并检查失效。风险更新、软撤销签名通知和应用、硬撤销的签名快照发布、版本同步及 UTC/单调时钟事件字段在封装中预留。正式采集关闭管控事件，未运行暴露窗口或集中重认证实验。

## 结果

四个真实链路验收会话通过之后开始正式采样。每个模式、方案、长度五轮，各轮预热 5 次并正式测量 30 次。两个模式均按同一组实验轮次聚合但分开统计。每个轮次使用重新初始化的 Holder 对象、新挑战、会话密钥和连接。共观察 {reads:,} 个正式成功读取，{fail_sessions} 个失败会话、{fail_rpc} 次失败或控制面不许可 RPC。续期尝试 {sum(x['renewal_attempts'] for x in result)} 次，成功续期 {sum(x['renewals'] for x in result)} 次。所有异常保留在原始文件。

| 连接模式 | 访问数 | 完整配对样本 | 全量 RBVP 均值 ms | RBVP-RAC 均值 ms | 端到端降幅 % | 均值降幅 95% CI % |
|---|---:|---:|---:|---:|---:|---:|
{blocks}

| 连接模式 | 成功握手/尝试 | TCP 建连均值 ms | TLS 握手均值 ms | TLS P95 ms | 会话恢复 |
|---|---:|---:|---:|---:|---:|
{tls_rows}

真实链路 RTT：{icmp_text} mTLS 已建立连接上另测应用层 echo 共 {len(rtt_measured)} 次，均值 {f(rtt_summary['mtls_echo_ms_mean'])} ms，P95 {f(rtt_summary['mtls_echo_ms_p95'])} ms，包含客户端、TLS 记录和服务器响应处理。

正式 CSV 汇总提供首认证并读取、后续读取和完整会话的 Mean、样本 SD、Median、nearest-rank P95。均值 95% CI 在五轮层重采样，枚举 5⁵ 个等概率样本，保留同轮相关性。节省比例使用同模式、同访问数、同轮次和迭代的成功配对。后续读取以单个成功请求记录，CI 仍整轮重采样。五轮只来自同一双机环境，不应将区间解释为跨部署预测。

## 适用范围

该结果用于论文的有线局域网双机端到端比较，可分开呈现初始认证与令牌复用。未涵盖实际 IIoT 传感器 I/O、生产代理或 TLS 终结器、远程 VDR、跨节点状态一致性和在线检测器。固定 Bearer/固定 PoP 在原消融配置中关闭部分持续风险或联动检查，正式比较以本阶段的两种完整指定方案为限。阶段三在采集和同步后停止。
'''
    (output/'network_phase3_report_zh.md').write_text(report,encoding='utf-8')
    print(json.dumps({'complete':complete,'groups_complete':sum(r['status']=='complete' for r in result),'formal_sessions':sum(r['formal_n'] for r in result),
                      'protected_reads':reads,'failed_sessions':fail_sessions,'failed_rpc':fail_rpc,
                      'mode_50':[r for r in paired if r['access_count']==50]},ensure_ascii=False,indent=2))
    return complete


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('received',type=Path);p.add_argument('output',type=Path)
    a=p.parse_args();publish(a.received,a.output)
