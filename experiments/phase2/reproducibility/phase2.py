#!/usr/bin/env python3
"""Timing and audit harness for the unchanged V4.1.0 protocol on one Pi."""

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import random
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
from pathlib import Path

from phase1_environment import collect, read, command

BASE = Path(__file__).resolve().parents[3] / 'prototype'
MIN_FREE = 64 * 2**20
EXPECTED_SETTINGS = {'attributes_per_vc': [8, 16, 32, 64, 120], 'access_counts': [1, 5, 10, 20, 50],
                     'warmup': 5, 'repetitions': 30, 'revocation_capacity': 1000}
OPS = ('rbvp_generation', 'rbvp_verification', 'rac_issuance', 'rac_request_generation', 'rac_request_verification')
SCHEMES = ('full_rbvp_each_access', 'adaptive_pop_dual')

METRIC_FIELDS = ('campaign_id', 'phase', 'iteration', 'attrs_per_vc', 'total_attrs', 'disclosed_attrs',
                 'operation', 'sample_origin', 'wall_ms', 'cpu_ms', 'process_peak_rss_kib', 'temperature_c',
                 'cpu_frequency_khz', 'status', 'error')
SESSION_FIELDS = ('campaign_id', 'phase', 'iteration', 'scheme', 'access_count', 'protected_reads',
                  'wall_ms', 'cpu_ms', 'first_auth_ms', 'subsequent_count', 'subsequent_wall_ms_json',
                  'subsequent_mean_wall_ms', 'rbvp_generations', 'rbvp_verifications', 'rac_issuances',
                  'renewal_attempts', 'renewals', 'pep_evaluations', 'access_success_rate', 'process_peak_rss_kib',
                  'temperature_c', 'cpu_frequency_khz', 'status', 'error', 'control_reasons_json')
RESOURCE_FIELDS = ('suite', 'campaign_id', 'phase', 'iteration', 'attrs_per_vc', 'access_count', 'scheme',
                   'point', 'wall_ms', 'cpu_ms', 'process_peak_rss_kib', 'process_pid', 'temperature_c',
                   'cpu_frequency_khz', 'per_core_frequency_khz_json', 'load_1m', 'available_disk_bytes',
                   'available_memory_kib', 'swap_free_kib', 'thermal_status', 'status', 'error')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def guard():
    disk = shutil.disk_usage(Path.cwd())
    if disk.free < MIN_FREE:
        raise RuntimeError(f'Insufficient disk space: {disk.free} bytes, required reserve {MIN_FREE}')
    return disk.free


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def emit(path, obj):
    temp = path.with_suffix(path.suffix + '.tmp')
    temp.write_text(json.dumps(obj, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    temp.replace(path)


def evidence_source(base):
    source = base / 'source'
    manifest = base / 'ORIGINAL.sha256'
    expected_manifest = 'b0f679ab73691eb062ded5bee65af4a0456da479fdd129452f8fbdfd1814e22a'
    expected_config = '8c194589bf2c786a9028d54e27ef0b208320ab3453a256d4434cc4942e172147'
    if digest(manifest) != expected_manifest or digest(source/'configs/paper.json') != expected_config:
        raise RuntimeError('Phase-one manifest or paper config changed')
    files = {}
    for line in manifest.read_text(encoding='utf-8').splitlines():
        sha, name = line.split('  ',1)
        if digest(source/name) != sha:
            raise RuntimeError('Original file digest mismatch: '+name)
        files[name] = sha
    expected_src = {str(p.relative_to(source)) for p in (source/'src').rglob('*.py')}
    if expected_src != {k for k in files if k.startswith('src/') and k.endswith('.py')}:
        raise RuntimeError('Unexpected Python file under the source tree')
    cfg = json.loads((source/'configs/paper.json').read_text())
    for k,value in EXPECTED_SETTINGS.items():
        if cfg.get(k) != value:
            raise RuntimeError('Unexpected formal parameter: '+k)
    return source, cfg, {'original_package_version':'4.1.0', 'manifest_sha256':expected_manifest,
                         'paper_config_sha256':expected_config, 'verified_original_files':len(files),
                         'core_file_sha256': {k:v for k,v in files.items() if k.startswith('src/')}}


def load_core(source):
    sys.path.insert(0, str(source/'src'))
    from anoncreds import RevocationRegistryDefinition, RevocationStatusList
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from ssi_rac.access_control import PDP, PEP, DeviceSession
    from ssi_rac.anoncreds_system import AnonCredsSSIEnvironment, REQUESTED_ATTRIBUTES
    from ssi_rac.core import canonical_json
    from ssi_rac.risk import RiskPolicy
    from ssi_rac.variants import get_scheme
    return locals()


class CSVLog:
    def __init__(self, path, fields):
        exists = path.exists()
        self.stream = path.open('a', encoding='utf-8', newline='')
        self.writer = csv.DictWriter(self.stream,fieldnames=fields)
        if not exists:
            self.writer.writeheader()
            self.stream.flush()

    def add(self, row):
        self.writer.writerow(row)
        self.stream.flush()

    def close(self):
        self.stream.close()


def snapshot():
    freq = {p.parent.parent.name: int(x) for p in sorted(Path('/sys/devices/system/cpu').glob('cpu[0-9]*/cpufreq/scaling_cur_freq'))
            if (x:=read(p)) and x.isdigit()}
    temp=read('/sys/class/thermal/thermal_zone0/temp')
    mem={}
    for line in (read('/proc/meminfo') or '').splitlines():
        if line.startswith(('MemAvailable:', 'SwapFree:')):
            name,value = line.split(':',1)
            mem[name]=int(value.split()[0])
    return {'temperature_c':float(temp)/1000 if temp and temp.isdigit() else None,
            'cpu_frequency_khz':freq.get('cpu0'), 'per_core_frequency_khz_json':json.dumps(freq, separators=(',',':')),
            'load_1m':os.getloadavg()[0], 'available_disk_bytes':guard(), 'available_memory_kib':mem.get('MemAvailable'),
            'swap_free_kib':mem.get('SwapFree'), 'process_peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            'process_pid':os.getpid()}


def cpu_wall():
    return time.perf_counter_ns(), time.process_time_ns()


def elapsed(times):
    return (time.perf_counter_ns()-times[0])/1e6, (time.process_time_ns()-times[1])/1e6


def app_read(context):
    if (context.resource_id, context.action) != ('sensor/temperature','read'):
        raise RuntimeError('Unexpected protected resource/action')
    return {'resource': context.resource_id, 'value_c': 22}


def exc_text(exc):
    return f'{type(exc).__name__}: {exc}'


def setup(core, attrs, config, work, resources, keys):
    """Profile registry-create APIs during initialization only, outside online timing."""
    profiled = {core[k].create.__code__ for k in ('RevocationRegistryDefinition','RevocationStatusList')}
    started, sums = {}, [0.0,0.0]
    calls=0

    def profiler(frame,event,arg):
        nonlocal calls
        if frame.f_code not in profiled:
            return
        if event=='call':
            started[frame]=cpu_wall()
            calls+=1
        elif event=='return' and frame in started:
            a,b=elapsed(started.pop(frame))
            sums[0]+=a
            sums[1]+=b

    def log(point, wall, cpu, status='success', error=''):
        resources.add(keys | snapshot() | {'point':point,'wall_ms':wall,'cpu_ms':cpu,'status':status,'error':error})

    begin=cpu_wall()
    sys.setprofile(profiler)
    try:
        env=core['AnonCredsSSIEnvironment'](attrs, config['revocation_capacity'], holder_count=2,
                                           work_dir=str(work), defer_issuance=True)
    except Exception as exc:
        sys.setprofile(None)
        log('crypto_environment_init_including_registry',*elapsed(begin),'failure',exc_text(exc))
        raise
    finally:
        sys.setprofile(None)
    wall,cpu=elapsed(begin)
    log('crypto_environment_init_including_registry',wall,cpu)
    log('registry_init_create_calls_subset',*sums,'success' if calls==6 else 'incomplete', '' if calls==6 else f'create calls: {calls}')
    if calls!=6:
        raise RuntimeError(f'Expected 6 original registry create API calls, got {calls}')
    start=cpu_wall()
    try:
        env.issue_holders(2)
    except Exception as exc:
        log('credential_issuance_2_holders',*elapsed(start),'failure',exc_text(exc))
        raise
    log('credential_issuance_2_holders',*elapsed(start))
    return env


def auth(env, scheme, counts=None, ctx=None, before_verify=None):
    ctx = ctx or env.new_context()
    if counts is not None:
        counts['rbvp_generations']+=1
    holder=env.generate_rbvp(ctx,bind_proof_context=scheme.bind_proof_context)
    try:
        if before_verify:
            before_verify(holder.rbvp,ctx)
        if counts is not None:
            counts['rbvp_verifications']+=1
        ok, result, reason=env.verify_rbvp(holder.rbvp,ctx,bind_proof_context=scheme.bind_proof_context)
        if not ok or result is None:
            raise RuntimeError(f'rbvp_rejected/{reason}')
        return ctx,holder,result
    except BaseException:
        env.release_rbvp(holder.rbvp)
        raise


def functional_regression(core, env):
    scheme=core['get_scheme']('adaptive_pop_dual')
    PDP,PEP,DeviceSession=(core[k] for k in ('PDP','PEP','DeviceSession'))
    pdp=PDP(scheme)
    completed=[]

    def check(name, expected, actual):
        completed.append({'test':name,'expected':expected,'actual':actual,'passed':actual==expected})

    ctx=env.new_context()
    holder=env.generate_rbvp(ctx,bind_proof_context=True)
    try:
        valid,_,reason=env.verify_rbvp(holder.rbvp,replace(ctx,resource_id='sensor/invalid'),bind_proof_context=True)
        check('reject_mismatched_context',[False,'context_mismatch'],[valid,reason])
    finally:
        env.release_rbvp(holder.rbvp)

    def session(risk=1000):
        ctx=env.new_context(risk_score_bp=risk,risk_level=core['RiskPolicy']().level(risk))
        ctx,holder,proof=auth(env,scheme,ctx=ctx)
        try:
            _,rac=pdp.issue_rac(proof)
            if rac is None:
                raise RuntimeError('Regression fixture was not authorized')
            return ctx,rac,DeviceSession(holder.ephemeral_private_key,rac,scheme)
        finally:
            env.release_rbvp(holder.rbvp)

    expctx,expires,expired_device=session(5999)
    ctx,rac,dev=session()
    bad=DeviceSession(core['Ed25519PrivateKey'].generate(),rac,scheme).make_request(ctx.resource_id,ctx.action)
    pep=PEP(pdp.public_key,scheme)
    check('reject_wrong_pop',['deny','holder_pop_invalid'],list(pep.verify_and_enforce(bad,env.registry_versions)))
    valid=dev.make_request(ctx.resource_id,ctx.action)
    first=pep.verify_and_enforce(valid,env.registry_versions)
    check('replay_positive_control',['permit','ok'],list(first))
    check('reject_repeated_request',['deny','request_replay'],list(pep.verify_and_enforce(valid,env.registry_versions)))
    expiry=int(expires.body['expires_at'])
    while time.time()<expiry+0.03:
        time.sleep(min(.2,max(.005,expiry+.03-time.time())))
    timed_out=expired_device.make_request(expctx.resource_id,expctx.action)
    check('require_reauth_after_real_expiry',['reauth','rac_expired'],list(PEP(pdp.public_key,scheme).verify_and_enforce(timed_out,env.registry_versions)))
    stale_ctx,_,stale_device=session()
    # Revoke a different fixture holder in this isolated environment.
    env.hard_revoke('Sta',target_device_index=1)
    newer=env.registry_versions
    old_req=stale_device.make_request(stale_ctx.resource_id,stale_ctx.action)
    check('require_reauth_on_new_registry_version',['reauth','stale_revocation_registry_version'],
          list(PEP(pdp.public_key,scheme).verify_and_enforce(old_req,newer)))
    return completed


def measure_components(core, env, attrs, campaign, suites, logs, resource_log):
    scheme=core['get_scheme']('adaptive_pop_dual')
    for phase,total in [('warmup',5),('sample',30)]:
        for i in range(1,total+1):
            env_ctx=env.new_context()
            snap=snapshot()
            record={'campaign_id':campaign,'phase':phase,'iteration':i,'attrs_per_vc':attrs,'total_attrs':3*attrs,'disclosed_attrs':9,
                    'temperature_c':snap['temperature_c'],'cpu_frequency_khz':snap['cpu_frequency_khz']}
            results={}
            holder=None
            chosen=OPS if suites=='E1' else OPS[:2]

            def measured(name,func):
                before=cpu_wall()
                try:
                    payload=func()
                except Exception as exc:
                    results[name]=(*elapsed(before),'failure',exc_text(exc),resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
                    raise
                results[name]=(*elapsed(before),'success','',resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
                return payload

            error=''
            try:
                holder=measured(OPS[0],lambda:env.generate_rbvp(env_ctx,bind_proof_context=True))
                valid,proof,reason=measured(OPS[1],lambda:env.verify_rbvp(holder.rbvp,env_ctx,bind_proof_context=True))
                if not valid or proof is None:
                    wall,cpu,_,_,mem=results[OPS[1]]
                    results[OPS[1]]=(wall,cpu,'failure',reason,mem)
                    raise RuntimeError(reason)
                if suites=='E1':
                    pdp=core['PDP'](scheme)
                    effect,rac=measured(OPS[2],lambda:pdp.issue_rac(proof))
                    if rac is None:
                        wall,cpu,_,_,mem=results[OPS[2]]
                        results[OPS[2]]=(wall,cpu,'failure',effect.reason,mem)
                        raise RuntimeError(effect.reason)
                    dev=core['DeviceSession'](holder.ephemeral_private_key,rac,scheme)
                    req=measured(OPS[3],lambda:dev.make_request(env_ctx.resource_id,env_ctx.action))
                    pep=core['PEP'](pdp.public_key,scheme)
                    decision,reason=measured(OPS[4],lambda:pep.verify_and_enforce(req,env.registry_versions))
                    if decision not in {'permit','limited_permit'}:
                        wall,cpu,_,_,mem=results[OPS[4]]
                        results[OPS[4]]=(wall,cpu,'failure',reason,mem)
                        raise RuntimeError(reason)
            except Exception as exc:
                error=exc_text(exc)
            finally:
                if holder is not None:
                    env.release_rbvp(holder.rbvp)
            for name in chosen:
                wall,cpu,status,why,mem=results.get(name,(None,None,'skipped',error,None))
                row=record | {'operation':name,'wall_ms':wall,'cpu_ms':cpu,'process_peak_rss_kib':mem,'status':status,'error':why}
                if suites=='E1':
                    logs['E1'].add(row | {'sample_origin':'E1_measured'})
                if name in OPS[:2]:
                    logs['E2'].add(row | {'sample_origin':'E1_reused_same_observation' if suites=='E1' else 'E2_measured'})
            resource_log.add({'suite':suites,'campaign_id':campaign,'phase':phase,'iteration':i,'attrs_per_vc':attrs,
                              'point':'trial_start','status':'failure' if error else 'success','error':error} | snap)
        print(f'{utc()} {suites} campaign={campaign} attrs={attrs} {phase}={total} completed',flush=True)


def session_trial(core, env, name, target):
    scheme=core['get_scheme'](name)
    canonical=core['canonical_json']
    effects={'allow','shrink'}
    permits={'permit','limited_permit'}
    reauth={'rac_expired','stale_revocation_registry_version','registry_update_requires_reauth'}
    pdp=pep=None
    counts=dict(rbvp_generations=0,rbvp_verifications=0,rac_issuances=0,renewal_attempts=0,renewals=0,pep_evaluations=0,protected_reads=0)
    reasons=[]
    later=[]
    first=None
    started=cpu_wall()

    def challenge(ctx):
        return len(canonical({'context':ctx.to_dict(),'registry_versions':env.registry_versions,
                              'proof_policy':'three-vc-minimal-disclosure'}))

    def auth_wire(a):
        return len(canonical({'pid':a.pid,'ephemeral_public_key':a.ephemeral_public_key,'disclosed':a.disclosed,
                              'context':a.context.to_dict(),'rbvp_digest':a.rbvp_digest,'registry_dependencies':a.registry_dependencies}))

    def full_baseline():
        # Reproduce original B1 serialization boundaries (experiments.py:502–534).
        ctx=env.new_context()
        challenge(ctx)
        _,holder,proof=auth(env,scheme,counts,ctx,before_verify=lambda p,c:len(p.wire_bytes()))
        try:
            decision=pdp.decide(proof)
            if decision.effect not in effects:
                raise RuntimeError(f'baseline_policy/{decision.reason}')
            challenge(ctx)
            len(holder.rbvp.wire_bytes())
            auth_wire(proof)
            app_read(ctx)
            counts['protected_reads']+=1
        finally:
            env.release_rbvp(holder.rbvp)

    def new_rac():
        nonlocal pdp,pep
        ctx,holder,proof=auth(env,scheme,counts)
        try:
            challenge(ctx)
            len(holder.rbvp.wire_bytes())
            auth_wire(proof)
            if pdp is None:
                pdp=core['PDP'](scheme)
            counts['rac_issuances']+=1
            decision,rac=pdp.issue_rac(proof)
            if rac is None or decision.effect not in effects:
                raise RuntimeError(f'rac_issuance/{decision.reason}')
            len(rac.wire_bytes())
            if pep is None:
                pep=core['PEP'](pdp.public_key,scheme)
            return ctx,core['DeviceSession'](holder.ephemeral_private_key,rac,scheme)
        finally:
            env.release_rbvp(holder.rbvp)

    def gate(ctx,device):
        req=device.make_request(ctx.resource_id,ctx.action)
        len(req.wire_bytes())
        counts['pep_evaluations']+=1
        return pep.verify_and_enforce(req,env.registry_versions)

    error=''
    try:
        if scheme.full_rbvp_each_access:
            pdp=core['PDP'](scheme)
            full_baseline()
            first=elapsed(started)[0]
            for _ in range(1,target):
                begin=time.perf_counter_ns()
                full_baseline()
                later.append((time.perf_counter_ns()-begin)/1e6)
        else:
            ctx,dev=new_rac()
            app_read(ctx)
            counts['protected_reads']+=1
            first=elapsed(started)[0]
            for _ in range(1,target):
                begin=time.perf_counter_ns()
                action,reason=gate(ctx,dev)
                if action=='reauth' and reason in reauth:
                    reasons.append(reason)
                    counts['renewal_attempts']+=1
                    ctx,dev=new_rac()
                    counts['renewals']+=1
                    action,reason=gate(ctx,dev)
                if action not in permits:
                    raise RuntimeError(f'pep/{action}/{reason}')
                app_read(ctx)
                counts['protected_reads']+=1
                later.append((time.perf_counter_ns()-begin)/1e6)
        if counts['protected_reads'] != target:
            raise RuntimeError('Different number of authorized resource reads')
    except Exception as exc:
        error=exc_text(exc)
    wall,cpu=elapsed(started)
    status='failure' if error else 'success'
    return counts | {'first_auth_ms':first,'wall_ms':wall,'cpu_ms':cpu,'subsequent_count':len(later),
                     'subsequent_wall_ms_json':json.dumps(later,separators=(',',':')),
                     'subsequent_mean_wall_ms':sum(later)/len(later) if later else None,
                     'access_success_rate':counts['protected_reads']/target,'status':status,'error':error,
                     'control_reasons_json':json.dumps(reasons,separators=(',',':')),
                     'process_peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}


def sessions(core,env,campaign,config,log,resources):
    rng=random.Random(int(config['seed'])+100000+campaign)
    for phase,total in [('warmup',5),('sample',30)]:
        for i in range(1,total+1):
            counts=list(config['access_counts'])
            rng.shuffle(counts)
            for num in counts:
                schemes=list(SCHEMES)
                rng.shuffle(schemes)
                for scheme in schemes:
                    snap=snapshot()
                    result=session_trial(core,env,scheme,num)
                    key={'campaign_id':campaign,'phase':phase,'iteration':i,'access_count':num,'scheme':scheme}
                    log.add(key | {'temperature_c':snap['temperature_c'],'cpu_frequency_khz':snap['cpu_frequency_khz']} | result)
                    resources.add(key | snap | {'suite':'E3','attrs_per_vc':8,'point':'trial_start','status':result['status'],'error':result['error']})
            print(f'{utc()} E3 campaign={campaign} {phase}={i}/{total} written',flush=True)


def child(base,stage,campaign):
    source,config,_=evidence_source(base)
    core=load_core(source)
    log1=CSVLog(Path('pi_component_raw.csv'),METRIC_FIELDS)
    log2=CSVLog(Path('pi_attribute_scaling_raw.csv'),METRIC_FIELDS)
    log3=CSVLog(Path('pi_session_raw.csv'),SESSION_FIELDS)
    resources=CSVLog(Path('pi_resource_usage.csv'),RESOURCE_FIELDS)
    try:
        attrs=[8] if stage in ('regression','E1','E3') else [16,32,64,120]
        if stage=='E2':
            random.Random(int(config['seed'])+campaign).shuffle(attrs)
        for a in attrs:
            guard()
            print(f'{utc()} {stage} campaign={campaign} attrs={a} start',flush=True)
            with tempfile.TemporaryDirectory(prefix='native_',dir=Path.cwd()) as work:
                env=setup(core,a,config,work,resources,{'suite':stage,'campaign_id':campaign,'attrs_per_vc':a})
                if stage=='regression':
                    tests=functional_regression(core,env)
                    passed=all(x['passed'] for x in tests)
                    emit(Path('pi_regression_tests.json'),{'status':'passed' if passed else 'failed', 'tests':tests, 'timestamp_utc':utc()})
                    if not passed:
                        raise RuntimeError('Negative security regression failed')
                elif stage in ('E1','E2'):
                    measure_components(core,env,a,campaign,stage,{'E1':log1,'E2':log2},resources)
                else:
                    sessions(core,env,campaign,config,log3,resources)
                del env
    except BaseException as exc:
        print(f'{utc()} {stage} campaign={campaign} fatal {exc_text(exc)}',flush=True)
        if stage=='regression' and not Path('pi_regression_tests.json').exists():
            emit(Path('pi_regression_tests.json'),{'status':'failed','tests':[],'error':exc_text(exc),'timestamp_utc':utc()})
        raise
    finally:
        for log in (log1,log2,log3,resources):
            log.close()


def campaign(base):
    _,original,identity=evidence_source(base)
    start=collect(Path.cwd())
    versions=start['packages']
    if (start['machine'],start['pointer_bits'],versions['anoncreds'],versions['cryptography'])!=('aarch64',64,'0.2.3','46.0.3'):
        raise RuntimeError('Unexpected architecture or protocol dependency version')
    if not all(x['ok'] for x in start['imports'].values()):
        raise RuntimeError('Original protocol imports failed')
    start['process_inventory']=command('ps','-eo','pid,ppid,comm,pcpu,pmem,rss','--sort=-pcpu')
    start['instantaneous_load']=os.getloadavg()
    start['minimum_free_disk_bytes']=MIN_FREE
    emit(Path('pi_phase2_environment.json'),{'start':start})
    emit(Path('pi_phase2_config.json'),identity | {'phase1_source':str(base/'source'), 'rsrc':'sensor/temperature',
         'action':'read', 'campaigns':5,'profile':EXPECTED_SETTINGS,'schemes':list(SCHEMES),'seed':original['seed'],
         'holder_count_per_env':2,'used_holder_index':0,'disclosed_per_vc':[2,4,3], 'schema_total_attrs':[24,48,96,192,360],
         'context_risk_bp':1000,'risk_level':'low','risk_ema_history_alpha':0.4,'risk_ema_current_eta':0.6,
         'risk_thresholds':[.3,.6,.8],'ttl':{'min_s':5,'max_s':60,'beta':2},
         'reuse_e1_for_e2_8_attrs':True,'serial_rounds':True,'p95':'nearest rank','ci95':'bootstrap resample complete rounds for estimate',
         'minimum_free_disk_bytes':MIN_FREE,'clock':'system wall clock checks; perf_counter_ns/process_time_ns for measurement'})
    status=Path('phase2_progress.json')
    traces=[]
    try:
        for stage in ('regression','E1','E2','E3'):
            rounds=[0] if stage=='regression' else range(1,6)
            for number in rounds:
                emit(status,{'status':'running','suite':stage,'campaign_id':number,'completed':traces,'timestamp_utc':utc()})
                guard()
                subprocess.run([sys.executable,__file__,'--base',str(base),'--child',stage,'--campaign',str(number)],check=True)
                traces.append([stage,number])
        emit(status,{'status':'completed','completed':traces,'timestamp_utc':utc()})
    except BaseException as exc:
        emit(status,{'status':'failed','completed':traces,'error':exc_text(exc),'timestamp_utc':utc()})
        raise
    finally:
        after=collect(Path.cwd())
        after['instantaneous_load']=os.getloadavg()
        emit(Path('pi_phase2_environment.json'),{'start':start,'end':after})


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base',type=Path,default=BASE)
    p.add_argument('--child',choices=('regression','E1','E2','E3'))
    p.add_argument('--campaign',type=int,default=0)
    a=p.parse_args()
    if a.child:
        child(a.base,a.child,a.campaign)
    else:
        campaign(a.base)
