"""Reconcile P4 raw records and report sampled intervals and Eq. (30) evaluations."""
import argparse
import csv
import json
import math
import statistics as stat
import time
from collections import Counter, defaultdict
from pathlib import Path

from run_exposure import MANIFEST, SCENARIOS

NS_MS = 1e6
BLOCKS = ('smoke', 'pilot', 'round1', 'round2', 'round3')
VALID_REFUSALS = {'rac_suspended', 'rac_expired', 'stale_revocation_registry_version', 'stale_registry_cache'}
MECHANISMS = dict(zip(sorted(VALID_REFUSALS), ('ttl', 'signed_notice', 'fail_closed_503', 'registry_version')))


def records(file):
    if file.exists():
        for line in file.read_text(encoding='utf-8').splitlines():
            yield json.loads(line)


def csv_file(file, rows, defaults=()):
    fields = list(dict.fromkeys([*defaults, *(key for row in rows for key in row)]))
    with file.open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: json.dumps(value, ensure_ascii=False, separators=(',',':'))
                             if isinstance(value, (list,dict)) else value for key,value in row.items()})


def json_file(file, data):
    file.write_text(json.dumps(data, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')


def settings():
    return {'v4_1_0_manifest_sha256':MANIFEST,
            'scheme':'adaptive_pop_dual','attrs_per_credential':8,'registered_capacity_per_credential':1000,
            'risk_pre_event_bp':1000,'risk_event_bp':7000,'event_trigger_after_initial_read_target_s':4.8,
            'nominal_risk_ttl_s':50,'registry_poll_interval_s':.5,'registry_max_stale_s':3.0,
            'risk_thresholds_bp':[3000,6000,8000],'risk_ttl_parameters':{'min_s':5,'max_s':60,'beta':2},
            'low_risk_source_max_reads_per_minute':120,
            'scenario_parameter_fields':['fault_mode','controlled_delay_ms','target_probe_interval_s','expected_reason'],
            'pilot_n_per_scenario':3,'formal_blocks':3,'formal_A3_trials_per_block':2,
            'formal_other_trials_per_block':10,'scenario_parameters':SCENARIOS,'seed':20261203,
            'primary_clock':'Windows perf_counter_ns, measured subprocess domain calibration',
            'activation_definitions':'L is capped at 0 before event; U is first effective non-read gate end; inclusive with tolerance',
            'statistics':'trial-level arithmetic mean, sample SD (n-1), median and nearest-rank P95 ceil(0.95n), maximum; all identifiable observations included'}


def paired_requests(events):
    combined = defaultdict(dict)
    for row in events:
        if row['kind'] not in ('gateway_access','client_probe'):
            continue
        slot = combined[row['trial_id'],row['request_seq']]
        source = 'server' if row['kind']=='gateway_access' else 'client'
        if source in slot:
            raise ValueError(f'Duplicate {source} record for {row["trial_id"]}/{row["request_seq"]}')
        slot[source] = row
    output = []
    for (trial,seq), slot in sorted(combined.items()):
        row = {'trial_id':trial, 'request_seq':seq}
        for name in ('server', 'client'):
            item = slot.get(name)
            row[name+'_present'] = item is not None
            if item:
                row.update({name+'_'+k:v for k,v in item.items() if k not in ('kind','origin','block','trial_id','request_seq')})
        if 'client' in slot:
            c = slot['client']
            row['client_rtt_ms'] = (c['client_receive_mono_ns']-c['client_send_mono_ns'])/NS_MS
        if 'server' in slot:
            s = slot['server']
            row['service_gate_ms'] = (s['mono_ns']-s['gate_start_mono_ns'])/NS_MS
        if len(slot)==2 and 'client_error' not in row:
            row['paired_outcome_agrees'] = all(slot['client'].get(k)==slot['server'].get(k)
                                               for k in ('http_status','reason','read'))
        output.append(row)
    return output


def one(rows, kind, purpose=None):
    return next((r for r in rows if r['kind']==kind and (purpose is None or r.get('purpose')==purpose)), {})


def calculate(block, cfg, events, requests, sync, calibration):
    trial, scenario = cfg['trial_id'], cfg['scenario']
    phase = 'formal' if block.startswith('round') else block
    result = {'trial_id':trial,'block':block,'phase':phase,'scenario':scenario,
              'configured_delay_ms':cfg['configured_delay_ms'],'probe_interval_target_ms':1000*cfg['interval_s'],
              'expected_reason':cfg['expected_reason'], 'probe_count':len(requests)}
    end = one(events, 'trial_complete')
    result.update(passed=end.get('passed',False),error=end.get('error','missing trial completion'),
                  paired_disagreements=sum(r.get('paired_outcome_agrees') is False for r in requests),
                  unpaired_observations=sum(not (r['server_present'] and r['client_present']) for r in requests),
                  client_transport_errors=sum('client_error' in r for r in requests),
                  client_rtt_median_ms=stat.median([r['client_rtt_ms'] for r in requests if 'client_rtt_ms' in r])
                      if any('client_rtt_ms' in r for r in requests) else None)
    result['client_other_nonpermit_count'] = sum(r['client_present'] and not r.get('client_read')
                                                and r.get('client_reason') not in VALID_REFUSALS for r in requests)
    risk = scenario.startswith('A')
    event = one(events, 'risk_input_received' if risk else 'hard_revoke_trigger')
    if not event:
        return result | {'classification':'missing_event'}
    t0 = event['mono_ns']
    relative = lambda value: (value-t0)/NS_MS
    good = [r for r in requests if r.get('server_read') is True]
    refused = [r for r in requests if r.get('server_reason') in VALID_REFUSALS and
               r['server_gate_start_mono_ns']>=t0 and
               (r['server_reason']!='stale_registry_cache' or r['server_http_status']==503)]
    first = min(refused, key=lambda r:r['server_mono_ns'], default={})
    last = max((r for r in good if not first or r['server_mono_ns'] < first['server_gate_start_mono_ns']),
               key=lambda r:r['server_mono_ns'], default={})
    client_first = min((r for r in refused if r.get('paired_outcome_agrees')),
                       key=lambda r:r['client_client_receive_mono_ns'], default={})
    client_last = max((r for r in good if r.get('paired_outcome_agrees') and
                       (not client_first or r['client_client_receive_mono_ns'] < client_first['client_client_receive_mono_ns'])),
                      key=lambda r:r['client_client_receive_mono_ns'], default={})
    ready = one(events,'rac_ready')
    expiry_s = event.get('rac_expiry_utc_s',ready.get('expires_at_utc_s'))
    ttl_rem = max(0, (expiry_s*1_000_000_000-event['utc_ns'])/NS_MS) if expiry_s else None
    calibration_margin = 0 if risk else sum(
        max(abs(value) for key,value in calibration.get(role,{'offset_lower_ns':1e6}).items()
            if key.endswith('_ns')) for role in ('gateway','rm')
    )/NS_MS
    offset = event['utc_ns']-event['mono_ns']
    relevant = [r for r in (last,first) if r]
    wall_spread = max((abs((r['server_utc_ns']-r['server_mono_ns'])-offset)/NS_MS for r in relevant),default=0)
    epsilon = max(.01, calibration_margin+.001, wall_spread + event.get('sample_ns',0)/NS_MS)
    lower = max(0, relative(last['server_gate_start_mono_ns'])) if last else None
    upper = relative(first['server_mono_ns']) if first else None
    reason = first.get('server_reason','')
    mechanism = MECHANISMS.get(reason,'')
    result.update(event_start_win_ns=t0, event_start_utc_ns=event['utc_ns'], rac_expiry_utc_s=expiry_s,
                  ttl_remaining_ms=ttl_rem, last_success_seq=last.get('request_seq'),
                  last_success_ms=relative(last['server_mono_ns']) if last else None,
                  first_refusal_seq=first.get('request_seq'), first_refusal_reason=reason, mechanism=mechanism,
                  first_refusal_ms=upper, first_refusal_http=first.get('server_http_status'),
                  first_refusal_event=first.get('server_registry_event'),
                  token_registry_versions=ready.get('registry_versions'),
                  refusal_registry_versions=first.get('server_registry_versions'),
                  old_operation_lower_ms=lower, old_operation_upper_ms=upper,
                  interval_width_ms=upper-lower if upper is not None and lower is not None else None,
                  client_first_refusal_rtt_ms=client_first.get('client_rtt_ms'),
                  client_observation_gap_ms=(client_first['client_client_receive_mono_ns'] -
                                             client_last['client_client_receive_mono_ns'])/NS_MS
                     if client_first and client_last else None,
                  permits_after_first_refusal=sum(r['server_mono_ns']>first['server_mono_ns'] for r in good)
                    if first else None, wall_mapping_spread_ms=wall_spread, comparison_tolerance_ms=epsilon)
    evidence = None
    deltas = []
    if risk:
        decision = one(events,'pdp_decision')
        notice = one(events,'pdp_signed_notice_generated')
        sent = one(events,'operator_notice_send')
        received = one(events,'pep_notice_received','measurement')
        applied = one(events,'pep_notice_applied','measurement')
        result['policy_notice_status'] = notice.get('status')
        if decision and notice:
            result.update(delta_dec_ms=relative(decision['mono_ns']),
                          sign_notice_ms=(notice['mono_ns']-decision['mono_ns'])/NS_MS)
        if sent and received and applied.get('applied'):
            result.update(notice_send_wire_ms=(received['mono_ns']-sent['mono_ns'])/NS_MS,
                          delta_notify_ms=(received['mono_ns']-decision['mono_ns'])/NS_MS,
                          delta_sync_ms=(applied['mono_ns']-received['mono_ns'])/NS_MS,
                          delta_enf_async_ms=0.0)
            deltas = [result[x] for x in ('delta_dec_ms','delta_notify_ms','delta_sync_ms')]
            evidence = relative(applied['mono_ns'])
        hold = one(events,'controlled_notification_hold_ended')
        if hold:
            result['actual_operator_hold_ms'] = (hold['mono_ns']-hold['hold_start_mono_ns'])/NS_MS
    else:
        pub = one(events,'registry_published')
        native = one(events,'hard_revoke_native_and_signature_done')
        rm = one(events,'rm_first_new_snapshot_response')
        result['rm_poll_hit_controlled_delay'] = bool(one(events,'rm_first_snapshot_fault'))
        updated = next((r for r in sync if r['registry_event']==event['registry_event']
                        and r['prior_registry_event']<r['registry_event']),{})
        if native:
            timing = native['native_timing_ms']
            result.update(native_hard_revoke_ms=timing['total_ms'], native_status_list_ms=timing['status_list_update_ms'],
                          native_witness_update_ms=timing['witness_update_ms'], native_state_sign_ms=timing['state_signature_ms'])
        if pub:
            result.update(delta_pub_ms=relative(pub['mono_ns']), published_registry_versions=pub['registry_versions'],
                          native_status_bit_before=pub['before_bit'],native_status_bit_after=pub['after_bit'])
        if pub and rm and updated:
            pre_pull = max(pub['mono_ns'],updated['sync_start_mono_ns'])
            wait = (pre_pull-pub['mono_ns'])/NS_MS
            pull = (updated['sync_reply_mono_ns']-pre_pull)/NS_MS
            apply = (updated['mono_ns']-updated['sync_reply_mono_ns'])/NS_MS
            result.update(cache_poll_wait_ms=wait, delta_prop_ms=pull,
                          rm_new_snapshot_since_publication_ms=(rm['mono_ns']-pub['mono_ns'])/NS_MS,
                          cache_verify_apply_ms=apply, delta_cache_ms=wait+apply, delta_enf_async_ms=0.0)
            deltas = [result[x] for x in ('delta_pub_ms','delta_prop_ms','delta_cache_ms')]
            evidence = relative(updated['mono_ns'])
        recovered_request = next((r for r in requests if r.get('server_reason')=='stale_revocation_registry_version'),{})
        if scenario=='B3' and first and reason=='stale_registry_cache':
            result.update(recovery_first_version_refusal_ms=relative(recovered_request['server_mono_ns'])
                          if recovered_request else None,
                          stale_deadline_ms=relative(first['server_last_refresh_mono_ns']+3_000_000_000),
                          stale_503_count=sum(r.get('server_http_status')==503 and r.get('server_reason')=='stale_registry_cache'
                                               for r in requests))
    result['active_state_effective_ms'] = evidence
    cutover = evidence
    if scenario=='A3':
        basis = 'TTL fallback; no notification delivery'
        scope = 'ttl_fallback'
        cutover = ttl_rem
    elif scenario=='B3':
        basis = 'Cache fail-closed fallback during deliberate outage'
        scope = 'freshness_nominal'
        cutover = result.get('stale_deadline_ms')
    else:
        basis = 'Risk Eq. (30), evaluated from assessed input' if risk else 'VC Eq. (30), online revoke to Gateway'
        scope = 'eq30_finite_delivery'
    result['estimated_mechanism_cutover_ms'] = cutover
    result['bound_basis'] = basis
    result['comparison_scope'] = scope
    active = sum(deltas) if deltas else None
    result['active_path_sum_ms'] = active
    if scenario=='A3':
        bound = ttl_rem
    elif scenario=='B3':
        fallback = result.get('stale_deadline_ms')
        bound = max(0,min(ttl_rem,fallback)) if ttl_rem is not None and fallback is not None else None
    elif active is not None and ttl_rem is not None and all(d >= -epsilon for d in deltas):
        bound = min(active,ttl_rem)
    else:
        bound = None
    result['bound_ms'] = bound
    result['authenticated_bounded_delivery_tested'] = scenario not in ('A3','B3') and active is not None
    classification = 'missing_measurement_or_prerequisite'
    if bound is not None and lower is not None and upper is not None:
        classification = ('clearly_exceeds_bound' if lower>bound+epsilon else
                          'clearly_within_bound' if upper<bound-epsilon else 'measurement_interval_overlaps_bound')
        result.update(bound_minus_lower_ms=bound-lower,bound_minus_upper_ms=bound-upper)
    result['classification'] = classification
    if cutover is not None:
        result['successful_gate_starts_after_cutover_tolerance'] = sum(
            relative(r['server_gate_start_mono_ns']) > cutover+epsilon for r in good)
    if cutover is not None and lower is not None and upper is not None:
        result['mechanism_corroborated_by_probes'] = (
            lower-epsilon <= cutover <= upper+epsilon and reason==cfg['expected_reason']
            and result['successful_gate_starts_after_cutover_tolerance']==0
            and result['permits_after_first_refusal']==0)
    return result


def statistics(values):
    items = sorted(v for v in values if v is not None)
    n = len(items)
    return {'n':n,'mean':stat.mean(items) if n else None,'sd':stat.stdev(items) if n>1 else None,
            'median':stat.median(items) if n else None,
            'p95':items[math.ceil(.95*n)-1] if n else None,'maximum':max(items,default=None)}


def aggregate(trials):
    values = []
    for phase, scenario in sorted({(x['phase'],x['scenario']) for x in trials}):
        subset = [r for r in trials if (r['phase'],r['scenario'])==(phase,scenario)]
        mechanisms = Counter(x.get('mechanism','') for x in subset)
        classified = Counter(x['classification'] for x in subset)
        group = {'phase':phase,'scenario':scenario,'trials':len(subset),'expected_outcomes':sum(x['passed'] for x in subset),
                 'mechanism_corroborated_n':sum(x.get('mechanism_corroborated_by_probes',False) for x in subset),
                 'ttl_n':mechanisms['ttl'],'signed_notice_n':mechanisms['signed_notice'],
                 'registry_version_n':mechanisms['registry_version'],'fail_closed_503_n':mechanisms['fail_closed_503'],
                 'clearly_exceeds_n':classified['clearly_exceeds_bound'],'clearly_within_n':classified['clearly_within_bound'],
                 'uncertain_n':classified['measurement_interval_overlaps_bound'],
                 'missing_n':classified['missing_event']+classified['missing_measurement_or_prerequisite']}
        for name in ('old_operation_lower_ms','old_operation_upper_ms','interval_width_ms','active_state_effective_ms',
                     'estimated_mechanism_cutover_ms','bound_ms','bound_minus_lower_ms','bound_minus_upper_ms',
                     'delta_dec_ms','delta_notify_ms','delta_sync_ms','delta_pub_ms','delta_prop_ms','delta_cache_ms',
                     'sign_notice_ms','actual_operator_hold_ms','cache_poll_wait_ms','cache_verify_apply_ms',
                     'native_hard_revoke_ms','native_status_list_ms','native_witness_update_ms','native_state_sign_ms',
                     'client_first_refusal_rtt_ms','client_observation_gap_ms','ttl_remaining_ms',
                     'recovery_first_version_refusal_ms'):
            values.append(group | {'metric':name} | statistics([row.get(name) for row in subset]))
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run_dir',type=Path)
    parser.add_argument('output',type=Path)
    args = parser.parse_args()
    raw, output = args.run_dir, args.output
    output.mkdir(parents=True,exist_ok=True)
    environment = json.loads((raw/'preflight.json').read_text(encoding='utf-8'))
    events = []
    for block in BLOCKS:
        for label, file in (('gateway','gw'),('registry','rm'),('operator','operator'),('pi','pi')):
            events.extend(dict(record,block=block,origin=label) for record in records(raw/block/f'{file}.jsonl'))
    requests = paired_requests(events)
    by_trial = defaultdict(list)
    request_by_trial = defaultdict(list)
    for event in events:
        by_trial[event.get('trial_id')].append(event)
    for request in requests:
        request_by_trial[request['trial_id']].append(request)
    trials = []
    for block in BLOCKS:
        own = [x for x in events if x['block']==block]
        sync = [x for x in own if x['kind']=='gateway_registry_sync']
        cal = one(own,'win_perf_counter_calibration')
        for cfg in (x for x in own if x['kind']=='trial_config'):
            trial = cfg['trial_id']
            trials.append(calculate(block,cfg,by_trial[trial],request_by_trial[trial],sync,cal))
    metrics = aggregate(trials)
    public_events = [x for x in events if x['kind'] not in ('gateway_access','client_probe')]
    csv_file(output/'exposure_events_raw.csv', public_events, ('block','origin','trial_id','kind','mono_ns','utc_ns'))
    csv_file(output/'exposure_requests_raw.csv', requests, ('trial_id','request_seq'))
    csv_file(output/'exposure_trial_summary.csv', trials, ('trial_id','block','phase','scenario'))
    csv_file(output/'exposure_metrics_summary.csv', metrics, ('phase','scenario','metric','n'))
    validation = ('trial_id','phase','block','scenario','bound_basis','comparison_scope','authenticated_bounded_delivery_tested',
                  'ttl_remaining_ms','active_path_sum_ms','estimated_mechanism_cutover_ms','bound_ms','old_operation_lower_ms',
                  'old_operation_upper_ms','bound_minus_lower_ms','bound_minus_upper_ms','comparison_tolerance_ms',
                  'classification','mechanism','first_refusal_reason','successes_after_cutover',
                  'successful_gate_starts_after_cutover_tolerance','permits_after_first_refusal',
                  'mechanism_corroborated_by_probes')
    csv_file(output/'exposure_bound_validation.csv',[{k:r[k] for k in validation if k in r} for r in trials],validation)
    tags = ('pi_environment','win_perf_counter_calibration','pi_transfer','pi_worker_ready','experiment_block','services_stopped')
    environment['blocks'] = [r for r in events if r['kind'] in tags]
    environment['analysis_host_clocks'] = {name: vars(time.get_clock_info(name)) for name in
                                           ('perf_counter','monotonic','time')}
    json_file(output/'phase4_environment.json',environment)
    tests = [r for r in public_events if r['kind'] in (
        'holder_control_role_rejected','notice_signature_negative_verified','revoked_holder_new_rbvp_nonpermit',
        'revoked_holder_new_rbvp_unexpected_success')]
    json_file(output/'exposure_functional_tests.json',{'pilot_trials':[r for r in trials if r['phase'] in ('pilot','smoke')],
              'specific_functional_checks':tests})
    json_file(output/'phase4_config.json', settings())
    (output/'exposure_execution.log').write_text('',encoding='utf-8')
    for block in BLOCKS:
        p=raw/block
        for n in ('registry.log','gateway.log','ssh.log'):
            if (p/n).exists():
                with (output/'exposure_execution.log').open('a',encoding='utf-8') as f:
                    f.write(f'\n----- {block}/{n} -----\n'+(p/n).read_text(encoding='utf-8',errors='replace'))
    print(json.dumps({'trials':len(trials),'requests':len(requests),
                      'trial_status':dict(Counter((r['phase']+' '+str(r['passed'])) for r in trials))},
                     ensure_ascii=False))


if __name__=='__main__':
    main()
