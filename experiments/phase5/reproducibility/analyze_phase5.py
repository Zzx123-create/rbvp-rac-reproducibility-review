"""Reconcile P5 RM, Gateway, Pi clocks and fixed-demand records."""
import argparse
import csv
import itertools
import json
import math
import statistics as st
from collections import Counter,defaultdict
from pathlib import Path

NS=1_000_000
OLD_REASONS={'stale_revocation_registry_version','registry_update_requires_reauth'}


def read(file):
    if file.is_file():
        for line in file.read_text(encoding='utf-8').splitlines():
            yield json.loads(line)


def write_csv(path,rows):
    fields=list(dict.fromkeys(k for r in rows for k in r))
    with path.open('w',encoding='utf-8-sig',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({k:json.dumps(v,ensure_ascii=False,separators=(',',':'))
                             if isinstance(v,(list,dict)) else v for k,v in row.items()})


def write_json(path,value):
    path.write_text(json.dumps(value,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')


def interpolate(values,prob):
    i=(len(values)-1)*prob
    low,high=math.floor(i),math.ceil(i)
    return values[low]+(values[high]-values[low])*(i-low)


def stats(values,ci=False):
    x=sorted(v for v in values if v is not None)
    n=len(x)
    out={'n':n,'mean':st.mean(x) if n else None,'sd':st.stdev(x) if n>1 else None,
         'median':st.median(x) if n else None,'p95':x[math.ceil(n*.95)-1] if n else None,
         'maximum':x[-1] if n else None}
    if ci and 2<=n<=5:
        samples=sorted(st.mean(y) for y in itertools.product(x,repeat=n))
        out.update(ci95_lower=interpolate(samples,.025),ci95_upper=interpolate(samples,.975))
    return out


def peak_per_second(times):
    times=sorted(times)
    left=best=0
    for right,t in enumerate(times):
        while t-times[left]>=1_000_000_000:
            left+=1
        best=max(best,right-left+1)
    return best


def analyze_run(folder, preliminary=False):
    job=json.loads((folder/'config.json').read_text(encoding='utf-8'))
    id=('first_attempt_' if preliminary else '')+job['run_id']
    job |= {'stage':'pilot_first_attempt' if preliminary else 'pilot' if id.startswith('pilot_') else 'formal',
            'run_id':id,'revocations_per_minute':job['hz']}
    cohort={r['holder'] for r in read(folder/'pi.jsonl') if r['kind']=='auth_start' and r['phase']=='initial'}
    win={}
    for origin,name in (('gateway','gateway'),('registry','rm'),('operator','operator')):
        win[origin]=[r | {'origin':origin,'run_id':id} for r in read(folder/f'{name}.jsonl')]
    pi=[r|{'run_id':id,'origin':'pi'} for r in read(folder/'pi.jsonl')]
    raw_win=sum(win.values(),[])
    routes=[r for r in win['gateway'] if r['kind']=='gateway_rpc']
    key=lambda r:(r['holder'],r['op_id'])
    gw_index={(r['path'],*key(r['trace'])):r for r in routes}
    demands=[]
    for p in (r for r in pi if r['kind']=='access'):
        match=gw_index.get(('/access',*key(p)))
        demands.append(p|{'gateway_observed':bool(match),'gateway_mono_ns':match.get('mono_ns') if match else None,
                          'paired_outcome_matches':(p.get('success')==match.get('read')
                                             and p.get('reason')==match.get('reason')) if match else None})
    auth=[r for r in pi if r['kind']=='auth_end']
    starts={key(r):r for r in pi if r['kind']=='auth_start'}
    holder_rows=[]
    for p in auth:
        server=gw_index.get(('/auth',*key(p)))
        start=starts[key(p)]
        holder_rows.append(p | {'queue_enter_ns':start['queue_enter_ns'],
              'queue_ms':start['queue_ms'],'controlled_backoff_ms':start['controlled_backoff_ms'],
              'gateway_observed':bool(server),'gateway_mono_ns':server.get('mono_ns') if server else None,
              'gateway_auth_gate_queue_ms':server.get('auth_gate_queue_ms') if server else None,
              'gateway_auth_verify_ms':server.get('verifier_ms') if server else None,
              'gateway_reason':server.get('reason') if server else None})
    holder_rows.extend(r for r in pi if r['kind'] in ('auth_start','auth_rpc'))
    operations=[r for r in demands if r['phase']=='frequency']
    load=next((r for r in pi if r['kind']=='load_started'),{})
    anchor=next((r for r in win['operator'] if r['kind']=='demand_seen_at_coordinator'),{})
    end=next((r for r in pi if r['kind']=='load_observation_end'),{})
    end_win=(anchor['demand_anchor_win_ns']+job['duration']*1_000_000_000) if anchor else max(
             (r['mono_ns'] for r in raw_win),default=None)
    end_pi=end.get('end_pi_ns',max((r['pi_ns'] for r in pi),default=0))
    involved={h:[] for h in cohort}
    success_routes={h:[] for h in cohort}
    for r in routes:
        h=r['trace']['holder']
        if h in involved and r['path']=='/auth' and r['expires_at_utc_s']:
            involved[h].append(r)
        if h in success_routes and r['path']=='/access' and r['read']:
            success_routes[h].append(r)
    for rows in (*involved.values(),*success_routes.values()):
        rows.sort(key=lambda r:r['mono_ns'])
    events=[]
    preceding_open={}
    for trigger in sorted((r for r in win['registry'] if r['kind']=='hard_revoke_trigger'),
                          key=lambda r:r['registry_event']):
        e=trigger['registry_event']
        published=next((r for r in win['registry'] if r['kind']=='registry_published' and r['registry_event']==e),{})
        sync=next((r for r in win['gateway'] if r['kind']=='gateway_registry_sync' and r['registry_event']==e
                   and r['prior_registry_event']<e),{})
        trigger_ns=trigger['mono_ns']
        sync_ns=sync.get('mono_ns')
        prior=trigger['prior_registry_versions']
        issued={}
        ttl_remaining=[]
        overlaps=0
        for h, history in involved.items():
            token=next((r for r in reversed(history) if r['mono_ns']<trigger_ns),None)
            if token and token['expires_at_utc_s']*1_000_000_000>trigger['utc_ns'] and token['rac_registry_versions']==prior:
                issued[h]=token
                ttl_remaining.append((token['expires_at_utc_s']*1_000_000_000-trigger['utc_ns'])/NS)
            if h in preceding_open and not any(r['mono_ns']<trigger_ns and r['mono_ns']>=preceding_open[h]
                                                for r in success_routes[h]):
                overlaps+=1
        eligible=set(issued)-{e}
        observed={}
        expired={}
        latest={}
        recovered={}
        last_ok={}
        for h in eligible|({e} & set(issued)):
            last_ok[h]=next((r for r in reversed(success_routes[h]) if r['mono_ns']<trigger_ns),None)
            after=[r for r in demands if r['holder']==h and r.get('gateway_mono_ns') is not None and sync_ns is not None
                   and r['gateway_mono_ns']>=sync_ns and (end_win is None or r['gateway_mono_ns']<=end_win)]
            # Match the exact signed issue timestamp and dependency version rather than a subsequent RAC.
            token=issued[h]
            old=[r for r in after if r['registry_versions']==prior and
                 r['issued_at_utc_s']==token['issued_at_utc_s']]
            matched=next((r for r in old if r['reason'] in OLD_REASONS),None)
            if matched:
                observed[h]=matched
            if any(r['reason']=='rac_expired' for r in old):
                expired[h]=True
            latest[h]=next((r for r in success_routes[h] if r['mono_ns']>=sync_ns
                            and (end_win is None or r['mono_ns']<=end_win)),None) if sync_ns else None
            if h in eligible and latest[h] is not None:
                recovered[h]=latest[h]
        re=[r for r in holder_rows if r['kind']=='auth_end' and r['from_event']==e and
            r['cause']=='registry' and r['phase'] in ('frequency','single_reauth')
            and (job['suite']=='single' or r['start_ns']<=end_pi)]
        completed=[r for r in re if r['success'] and (job['suite']=='single' or r['pi_ns']<=end_pi)]
        # Pilot and single runs prove that the revoked Holder's true RBVP is rejected by the verifier.
        revoked_proofs=[r for r in holder_rows if r['kind']=='auth_end' and r['cause']=='revoked_control' and
                        r['from_event']==e]
        revoked_gate=revoked_proofs[0]['gateway_reason'] if revoked_proofs else None
        unrecovered=eligible-set(recovered)
        for h in eligible:
            readback=recovered.get(h)
            finish=readback['mono_ns'] if readback else None
            lag=(finish-sync_ns)/NS if finish is not None else None
            if sync_ns:
                preceding_open[h]=sync_ns
            pa=next((r for r in demands if readback and r['holder']==h and r['gateway_mono_ns']==finish),None)
            prev=next((r for r in reversed(demands) if r['holder']==h and r.get('gateway_mono_ns')
                       ==(last_ok[h] or {}).get('mono_ns')),None)
            holder_rows.append({'kind':'event_holder_recovery','run_id':id,'event':e,'holder':h,
                'actual_collateral_version_rejection':h in observed,'expired_before_observed_version_rejection':h in expired,
                'recovered':h in recovered,'censored':h in unrecovered,'holder_recovery_latency_ms':lag,
                'right_censor_lower_bound_ms':(end_win-sync_ns)/NS if h in unrecovered and end_win and sync_ns else None,
                'last_success_win_ns':(last_ok[h] or {}).get('mono_ns'),
                'last_success_pi_ns':prev.get('done_ns') if prev else None,
                'old_rejection_win_ns':observed[h]['gateway_mono_ns'] if h in observed else None,
                'first_recovery_win_ns':finish,
                'first_recovery_pi_ns':pa.get('done_ns') if pa else None,
                'observed_nonpermit_to_read_ms':(pa['done_ns']-observed[h]['done_ns'])/NS
                   if pa and h in observed else None,
                'observed_interread_gap_ms':(pa['done_ns']-prev['done_ns'])/NS if pa and prev else None})
        delays=[(r['mono_ns']-sync_ns)/NS for r in recovered.values()] if sync_ns else []
        actual=set(observed)&eligible
        events.append(job | {'event_id':f'{id}-{e}','registry_event':e,'revoked_holder_id':e,
            'rm_trigger_win_ns':trigger_ns,'gateway_sync_win_ns':sync_ns,'registry_version_before':prior,
            'registry_version_after':published.get('registry_versions'),
            'online_publication_ms':(published['mono_ns']-trigger_ns)/NS if published else None,
            'sync_after_trigger_ms':(sync_ns-trigger_ns)/NS if sync_ns else None,
            'active_rac_count_before_event':len(issued),'revoked_holder_active_rac_count':int(e in issued),
            'eligible_collateral_rac_count':len(eligible),'collateral_invalidated_rac_count':len(actual),
            'observed_invalidated_rac_count':len(observed),'old_rac_expired_instead_n':len(expired),
            'unconfirmed_collateral_n':len(eligible-actual),
            'collateral_fraction':len(actual)/len(eligible) if eligible else None,
            'remaining_ttl_min_ms':min(ttl_remaining,default=None),
            'remaining_ttl_max_ms':max(ttl_remaining,default=None),
            'reauthentication_started_count':len(re),'reauthentication_completed_count':len(completed),
            'reauthentication_failed_count':sum(not r['success'] for r in re),
            'reauthentication_pending_at_observation_end':len(re)-len(completed)-sum(not r['success'] for r in re),
            'authentication_mean_ms':stats([r['authentication_ms'] for r in re])['mean'],
            'authentication_queue_mean_ms':stats([r['queue_ms'] for r in re])['mean'],
            'global_recovery_time_ms':max(delays,default=None) if not unrecovered else None,
            'last_observed_recovery_ms':max(delays,default=None),'recovered_count':len(recovered),
            'unrecovered_count':len(unrecovered),'prior_event_still_unrecovered_count':overlaps,
            'revoked_holder_old_rac_rejected':(e in observed) if job['suite']=='single' else None,
            'revoked_holder_reauth_reason':revoked_gate})
    resource=[]
    for r in [x for x in pi if x['kind']=='pi_resource']+[x for x in raw_win if x['kind']=='windows_resource']:
        if r['kind']=='windows_resource':
            resource.extend({k:v for k,v in r.items() if k!='processes'}|x for x in r['processes'])
        else:
            resource.append(r)
    version_slots={}
    for demand in operations:
        version=demand.get('gateway_event')
        if version is not None and version>0 and demand.get('slot') is not None:
            version_slots[version]=min(version_slots.get(version,demand['slot']),demand['slot'])
    for i,event in enumerate(events):
        if job['suite']=='single':
            attributed=[r for r in demands if r['phase'] in ('old','first_recovery')]
        else:
            start=version_slots.get(event['registry_event'])
            stop=min((slot for ver,slot in version_slots.items() if ver>event['registry_event']),
                     default=job['duration'])
            attributed=[r for r in operations if start is not None and start<=r['slot']<stop]
        t1=events[i+1]['rm_trigger_win_ns'] if i+1<len(events) else end_win
        samples=[r for r in resource if r['kind']=='windows_resource' and r['role']=='gateway'
                 and event['rm_trigger_win_ns']<=r['mono_ns']<=t1] if t1 else []
        counts=defaultdict(float)
        for sample in samples:
            counts[sample['mono_ns']]+=sample['cpu_pct']
        event.update(access_attempt_count=sum(r['sent'] for r in attributed),
                     scheduled_demand_count=len(attributed) if job['suite']=='frequency' else None,
                     successful_access_count=sum(r['success'] for r in attributed),
                     deadline_met_count=sum(r['deadline_met'] for r in attributed) if job['suite']=='frequency' else None,
                     failure_reasons=dict(Counter(r['reason'] for r in attributed if not r['success'])),
                     peak_gateway_cpu_pct=max(counts.values(),default=None),
                     gateway_process_peak_rss_kib=max((r['peak_rss_kib'] for r in samples),default=None),
                     isolated_recovery_throughput_per_s=1000*event['recovered_count']/event['global_recovery_time_ms']
                       if job['suite']=='single' and event['global_recovery_time_ms'] else None)
    retained=[r for r in operations if r.get('due_ns') and load.get('start_pi_ns',0)<=r['due_ns']<end_pi]
    auth_in_window=[r for r in holder_rows if r['kind']=='auth_end' and r['phase']=='frequency'
                    and r['start_ns']<=end_pi]
    attempt_window=[r for r in routes if r['path']=='/auth' and r['trace']['phase'] in ('frequency','single_reauth')
                     and (job['suite']=='single' or r['inbound_mono_ns']<=end_win)]
    others=Counter(r['reason'] for r in retained if not r['deadline_met'])
    cpu_window=[r for r in resource if r['kind']=='windows_resource' and
                (not anchor or anchor['demand_anchor_win_ns']<=r['mono_ns']<=end_win)]
    pid_samples=defaultdict(float)
    for r in cpu_window:
        if r['role']=='gateway':
            pid_samples[r['mono_ns']]+=r['cpu_pct']
    availability=sum(r['deadline_met'] for r in retained)
    setup=next((r for r in pi if r['kind']=='setup_done'),{})
    plan=next((r for r in win['operator'] if r['kind']=='run_setup'),{})
    published_trigger_order=[r['rm_trigger_win_ns'] for r in events]
    cadence=[(y-x)/1e9 for x,y in zip(published_trigger_order,published_trigger_order[1:])]
    gaps=[r['observed_interread_gap_ms'] for r in holder_rows if r['kind']=='event_holder_recovery'
          and r['observed_interread_gap_ms'] is not None]
    recovery_latencies=[r['holder_recovery_latency_ms'] for r in holder_rows if r['kind']=='event_holder_recovery'
                        and r['holder_recovery_latency_ms'] is not None]
    observed_downtime=[r['observed_nonpermit_to_read_ms'] for r in holder_rows if r['kind']=='event_holder_recovery'
                       and r['observed_nonpermit_to_read_ms'] is not None]
    reauth_group=auth_in_window if job['suite']=='frequency' else [r for r in holder_rows
         if r['kind']=='auth_end' and r['cause']=='registry']
    starts_group=[r['inbound_mono_ns'] for r in attempt_window]
    pending=0
    if job['suite']=='frequency':
        for h in cohort:
            latest=max((r for r in retained if r['holder']==h),key=lambda v:v['slot'],default=None)
            if latest and not latest['success']:
                pending+=1
    run=job | {'scheduled_demand_count':job['n']*job['duration'],'observed_scheduled_rows':len(retained),
        'sent_access_count':sum(r['sent'] for r in retained),'successful_access_count':sum(r['success'] for r in retained),
        'deadline_met_count':availability,
        'on_time_availability':availability/(job['n']*job['duration']) if job['duration'] else None,
        'missing_scheduled_rows':job['n']*job['duration']-len(retained),'deadline_failure_reasons':dict(others),
        'access_p95_ms':stats([(r['done_ns']-r['due_ns'])/NS for r in retained if r['success']])['p95'],
        'events':len(events),'event_overlap_count':sum(e['prior_event_still_unrecovered_count']>0 for e in events),
        'auth_started':len(reauth_group),'auth_completed':sum(r['success'] and
                   (job['suite']=='single' or r['pi_ns']<=end_pi) for r in reauth_group),
        'auth_failed':sum(not r['success'] and (job['suite']=='single' or r['pi_ns']<=end_pi) for r in reauth_group),
        'reauth_cause_counts':dict(Counter(r['cause'] for r in reauth_group)),
        'registry_reauth_attempt_count':sum(r['cause']=='registry' for r in reauth_group),
        'ttl_reauth_attempt_count':sum(r['cause']=='ttl' for r in reauth_group),
        'risk_reauth_attempt_count':sum(r['cause']=='risk' for r in reauth_group),
        'auth_latency_p95_ms':stats([r['authentication_ms'] for r in reauth_group])['p95'],
        'auth_worker_queue_p95_ms':stats([r['queue_ms'] for r in reauth_group])['p95'],
        'server_auth_queue_p95_ms':stats([r['auth_gate_queue_ms'] for r in attempt_window])['p95'],
        'peak_auth_arrivals_1s':peak_per_second(sorted(starts_group)),
        'completed_per_s':sum(r['success'] and r['pi_ns']<=end_pi for r in reauth_group)/job['duration'] if job['duration'] else None,
        'holder_recovery_p95_ms':stats(recovery_latencies)['p95'],
        'observed_inter_read_gap_p95_ms':stats(gaps)['p95'],
        'observed_nonpermit_to_read_p95_ms':stats(observed_downtime)['p95'],
        'global_recovery_p95_ms':stats([e['global_recovery_time_ms'] for e in events])['p95'],
        'unrecovered_holder_event_count':sum(e['unrecovered_count'] for e in events),
        'last_slot_without_read':pending,
        'cpu_gateway_peak_pct_one_core_basis':max(pid_samples.values(),default=None),
        'gateway_process_peak_rss_kib':max((r['peak_rss_kib'] for r in cpu_window if r['role']=='gateway'),default=None),
        'pi_process_peak_rss_kib':max((r['peak_rss_kib'] for r in resource if r['kind']=='pi_resource'),default=None),
        'min_pi_ramdisk_free_bytes':min((r['disk_free_bytes'] for r in resource if r['kind']=='pi_resource'),default=None),
        'initial_read_success_count':setup.get('ready'),'rac_issuance_spread_s':setup.get('time_spread_s'),
        'access_pair_mismatches':sum(r['paired_outcome_matches'] is False for r in demands),
        'raw_access_transport_error_count':sum(r['reason']=='transport_error' for r in demands)}
    run.update(business_holder_count=job['n'],
        additional_revocation_target_count=len(plan.get('planned_offsets_s',[])),
        total_issued_holder_count=plan.get('issued'),
        publication_trigger_interval_min_s=min(cadence,default=None),
        publication_trigger_interval_max_s=max(cadence,default=None))
    return (raw_win+[r for r in pi if r['kind'] not in ('access','auth_start','auth_end','auth_rpc','pi_resource')],
            holder_rows,demands,resource,events,run)


def summarize(runs,match):
    metrics=('on_time_availability','successful_access_count','deadline_met_count','access_p95_ms','auth_started',
        'auth_completed','auth_failed','registry_reauth_attempt_count','ttl_reauth_attempt_count','risk_reauth_attempt_count',
        'auth_latency_p95_ms','auth_worker_queue_p95_ms','server_auth_queue_p95_ms','peak_auth_arrivals_1s',
        'completed_per_s','holder_recovery_p95_ms','observed_inter_read_gap_p95_ms',
        'observed_nonpermit_to_read_p95_ms','global_recovery_p95_ms',
        'unrecovered_holder_event_count','last_slot_without_read','event_overlap_count',
        'cpu_gateway_peak_pct_one_core_basis','gateway_process_peak_rss_kib','pi_process_peak_rss_kib')
    rows=[]
    for hz,backoff in sorted({(r['hz'],r['backoff_ms']) for r in runs if match(r)}):
        subset=[r for r in runs if match(r) and (r['hz'],r['backoff_ms'])==(hz,backoff)]
        rows.extend({'frequency_per_min':hz,'backoff_ms':backoff,'metric':m,'independent_runs':len(subset)}|
                    stats([r[m] for r in subset],True) for m in metrics)
    return rows


def main():
    cli=argparse.ArgumentParser()
    cli.add_argument('raw',type=Path)
    cli.add_argument('out',type=Path)
    cli.add_argument('--prior',type=Path)
    a=cli.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    groups=[[],[],[],[],[],[]]
    for root in (a.prior,a.raw):
        if root:
            for folder in sorted(p for p in root.iterdir() if p.is_dir() and (p/'config.json').exists()):
                for target,item in zip(groups,analyze_run(folder,root==a.prior)):
                    target.extend(item if isinstance(item,list) else [item])
    for name,rows in zip(('events_raw','holder_raw','access_raw','resource_usage','event_summary','run_summary'),groups):
        write_csv(a.out/f'reauth_{name}.csv',rows)
    runs=groups[-1]
    formal=lambda r:r['suite']=='frequency' and r['stage']=='formal'
    write_csv(a.out/'reauth_frequency_summary.csv',summarize(runs,lambda r:formal(r) and not r['backoff_ms']))
    mitigation=summarize(runs,lambda r:formal(r) and r['hz']==6)
    paired=defaultdict(dict)
    for r in runs:
        if formal(r) and r['hz']==6:
            paired[r['run_id'].split('_')[1]][r['backoff_ms']]=r
    for metric in ('peak_auth_arrivals_1s','auth_worker_queue_p95_ms','on_time_availability',
                   'global_recovery_p95_ms','cpu_gateway_peak_pct_one_core_basis'):
        changes=[pair[750][metric]-pair[0][metric] for pair in paired.values()
                 if {0,750}<=pair.keys() and pair[750][metric] is not None and pair[0][metric] is not None]
        if changes:
            mitigation.append({'frequency_per_min':6,'backoff_ms':750,'metric':metric,
               'comparison':'paired_backoff_minus_immediate','independent_runs':len(changes)}|stats(changes,True))
    write_csv(a.out/'reauth_mitigation_summary.csv',mitigation)
    env=json.loads((a.raw/'environment.json').read_text(encoding='utf8'))
    env.update(v4_1_0_original_manifest_sha256='6fc808b8005163d9f7b0d20add935178f698c8ae2d6dbba71cb33161365036f2',
               pi_ip='192.0.2.10',gateway='192.0.2.20:19443',registry='127.0.0.1:19444',
               physical_pi_count=1)
    env['pi_worker_environments']=[r for r in groups[0] if r['kind']=='worker_ready']
    env['observed_tls_peers']=[r for r in groups[0] if r['kind']=='gateway_verified']
    write_json(a.out/'phase5_environment.json',env)
    write_json(a.out/'phase5_config.json',{'runs':[{k:r[k] for k in ('run_id','stage','suite','n','hz','duration',
        'backoff_ms','seed')} for r in runs],'attrs_per_VC':8,'registry_capacity':1000,
        'physical_pi_count':1,'holder_auth_workers':4,'holder_access_workers':12,'demand_period_ms':1000,
        'read_deadline_ms':800,'5C_backoff_distribution':'uniform [0, 750 ms], only registry-triggered reauth',
        'CI95_method':'exact run-level percentile bootstrap over all n^n independent-run resamples; descriptive for n=3',
        'statistic_p95':'nearest rank ceil(.95 n); across-run summary of within-run percentiles where specified'})
    gate=a.raw/'pilot_gate.json'
    fixture_checks=[]
    for root in (a.prior,a.raw):
        if root:
            for d in sorted(root.glob('*/fixture/holders')):
                items=[json.loads(p.read_text(encoding='utf-8')) for p in d.glob('*.json')]
                fixture_checks.append({'run_directory':d.parent.parent.name,'source_run':root.name,
                    'holders':len(items),'distinct_link_secrets':len({i['link_secret'] for i in items}),
                    'distinct_Sta_revocation_indices':len({i['indices']['Sta'] for i in items}),
                    'holders_with_all_three_vcs':sum(set(i['credentials'])=={'ID','Cap','Sta'} for i in items)})
    write_json(a.out/'phase5_functional_tests.json',{'pilot_gate':json.loads(gate.read_text()) if gate.exists() else None,
        'single_events':[r for r in groups[4] if r['suite']=='single'],
        'fixture_validation_counts_no_secret_material':fixture_checks,
        'run_complete_marker':(a.raw/'complete.json').exists()})
    with (a.out/'reauth_execution.log').open('w',encoding='utf-8') as f:
        for root in (a.prior,a.raw):
            if root:
                for p in [root.with_name(root.name+'_stdout.log'),root.with_name(root.name+'_stderr.log')]+[
                    p/name for p in sorted(root.iterdir()) if p.is_dir() for name in ('registry.log','gateway.log','ssh.log')]:
                    if p.is_file():
                        f.write(f'\n--- {root.name}: {p.parent.name}/{p.name} ---\n')
                        f.write(p.read_text(encoding='utf-8',errors='replace'))
    print(json.dumps({'runs':len(runs),'access':len(groups[2]),'events':len(groups[4])}))


if __name__=='__main__':
    main()
