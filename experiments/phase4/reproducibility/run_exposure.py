"""Orchestrate P4 on Windows. Stream Pi observations over authenticated SSH."""
import argparse
import copy
import hashlib
import json
import os
import queue
import random
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
WIN = os.getenv('RBVP_WIN_IPV4', '192.0.2.20')
GATEWAY = f'{WIN}:19443'
REGISTRY = '127.0.0.1:19444'
PI_IPV4 = os.getenv('RBVP_PI_IPV4', '192.0.2.10')
TARGET = f"{os.getenv('RBVP_PI_USER', 'lab')}@{PI_IPV4}"
PI_BASE = os.getenv('RBVP_PI_BASE', '/home/lab/RBVP_RAC')
MANIFEST = 'b0f679ab73691eb062ded5bee65af4a0456da479fdd129452f8fbdfd1814e22a'
HOST_FP = os.getenv('RBVP_PI_HOST_FINGERPRINT')
SCENARIOS = {
    'A1': ('normal', 0, .01, 'rac_suspended'),
    'A2-100': ('delay', 100, .01, 'rac_suspended'),
    'A2-500': ('delay', 500, .01, 'rac_suspended'),
    'A2-1000': ('delay', 1000, .012, 'rac_suspended'),
    'A3': ('drop', 0, .5, 'rac_expired'),
    'B1': ('normal', 0, .01, 'stale_revocation_registry_version'),
    'B2-100': ('delay', 100, .012, 'stale_revocation_registry_version'),
    'B2-500': ('delay', 500, .02, 'stale_revocation_registry_version'),
    'B2-1000': ('delay', 1000, .02, 'stale_revocation_registry_version'),
    'B3': ('unavailable', 4600, .045, 'stale_registry_cache'),
}


def dump(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')


def ssh_opts(key, known):
    line = subprocess.check_output(['ssh-keygen', '-lf', str(known)], encoding='utf-8')
    if not HOST_FP or HOST_FP not in line.split() or '(ED25519)' not in line:
        raise RuntimeError('Unexpected Raspberry Pi host key')
    return ['-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'ConnectTimeout=8', '-o', f'UserKnownHostsFile={known}',
            '-o', 'HostKeyAlgorithms=ssh-ed25519', '-i', str(key)]


def call(cmd, timeout=60):
    return subprocess.run(cmd, check=True, text=True, encoding='utf-8', errors='replace',
                          capture_output=True, timeout=timeout).stdout


def ssh(opts, command, timeout=60):
    return call(['ssh', *opts, TARGET, command], timeout)


def q(path):
    return shlex.quote(str(path))


def check(args, opts):
    with socket.socket() as sock:
        sock.bind((WIN, 0))
    for endpoint in (GATEWAY, REGISTRY):
        ip, port = endpoint.split(':')
        with socket.socket() as sock:
            sock.settimeout(1)
            if sock.connect_ex((ip, int(port))) == 0:
                raise RuntimeError(f'Existing listener at {endpoint}')
    previous = json.loads(args.p3_deployment.read_text(encoding='utf-8'))
    remote_p3 = previous['remote_directory']
    if not re.fullmatch(re.escape(PI_BASE) + r'/phase3_[0-9]+_[A-Za-z0-9]+', remote_p3):
        raise RuntimeError('Invalid discovered P3 directory')
    for f in ('phase3.py', 'phase3_net/services.py', 'phase3_net/credentials.py',
              'phase3_net/transport.py', 'phase3_net/bench.py'):
        prior = args.p3 / f
        h = hashlib.sha256(prior.read_bytes()).hexdigest()
        if h != hashlib.sha256((args.p3_published/f).read_bytes()).hexdigest():
            raise RuntimeError(f'P3 published source differs: {f}')
        actual = ssh(opts, f'sha256sum {q(remote_p3+"/"+f)}').split()[0]
        if h != actual:
            raise RuntimeError(f'Pi P3 source differs: {f}')
    command = (
        f'df -B1 --output=avail {q(PI_BASE)} | tail -1; '
        f'ls -ld {q(remote_p3)} {q(remote_p3+"/tls")} {q(remote_p3+"/holder.json")}; '
        f'sha256sum {q(args.pi_source+"/ORIGINAL.sha256")}; '
        f'uname -m; {q(PI_BASE+"/.venv/bin/python")} --version'
    )
    probe = ssh(opts, command)
    free = int(probe.splitlines()[0].strip())
    if free < 112*2**20:
        raise RuntimeError(f'Pi only has {free} bytes free; requires at least 112 MiB')
    if MANIFEST not in probe or '\naarch64\n' not in probe:
        raise RuntimeError(f'Unexpected Raspberry Pi source or architecture: {probe}')
    return remote_p3, free, probe


class Worker:
    def __init__(self, opts, args, remote, remote_p3, path):
        env = f'PYTHONDONTWRITEBYTECODE=1 RBVP_PI_IPV4={q(PI_IPV4)}'
        command = (f'{env} {q(PI_BASE+"/.venv/bin/python")} -u {q(remote+"/phase4.py")} '
                   f'--source {q(args.pi_source)} --p3 {q(remote_p3)} holder '
                   f'--lab {q(remote)} --gateway {GATEWAY}')
        self.log = (path/'pi.jsonl').open('x', encoding='utf-8')
        self.err = (path/'ssh.log').open('xb')
        self.proc = subprocess.Popen(['ssh','-T',*opts,TARGET,command], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=self.err, text=True,
                                     encoding='utf-8', errors='replace', bufsize=1,
                                     creationflags=subprocess.CREATE_NO_WINDOW)
        self.queue = queue.Queue()
        self.reader = threading.Thread(target=self.receive, daemon=True)
        self.reader.start()

    def receive(self):
        try:
            for line in self.proc.stdout:
                row = json.loads(line)
                observed = time.perf_counter_ns()
                self.queue.put(row)
                safe = {k:v for k,v in row.items() if k != 'rac_id'}
                self.log.write(json.dumps(safe | {'windows_received_mono_ns': observed}, ensure_ascii=False)+'\n')
                self.log.flush()
        finally:
            self.queue.put({'kind': 'worker_eof'})

    def send(self, obj):
        self.proc.stdin.write(json.dumps(obj)+'\n')
        self.proc.stdin.flush()

    def next(self, deadline):
        try:
            row = self.queue.get(timeout=max(0, deadline-time.monotonic()))
        except queue.Empty as exc:
            raise TimeoutError('Timed out waiting for Pi observations') from exc
        if row['kind'] == 'worker_eof':
            raise RuntimeError('Pi SSH worker ended unexpectedly')
        return row

    def close(self):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        self.reader.join(timeout=5)
        self.log.close()
        self.err.close()


def start(args, lab, role, holders):
    cmd = [sys.executable,'-u',str(HERE/'phase4.py'),'--source',str(args.source),
           '--p3',str(args.p3), role,'--lab',str(lab),'--hard-holders',str(holders)]
    path = lab/f'{role}.log'
    with path.open('xb') as stream:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT,
                                env=os.environ | {'PYTHONDONTWRITEBYTECODE':'1'},
                                creationflags=subprocess.CREATE_NO_WINDOW)
    deadline = time.monotonic()+600
    while proc.poll() is None and time.monotonic() < deadline:
        if b'Mutual TLS ready' in path.read_bytes():
            return proc
        time.sleep(.25)
    if proc.poll() is None:
        proc.terminate()
    raise RuntimeError(f'{role} failed to start; see {path}')


def transfer(opts, lab, remote):
    bundle = lab/'pi_private.tar.gz'
    with tarfile.open(bundle, 'x:gz') as archive:
        for n in ('phase4.py','exposure_holder.py'):
            archive.add(HERE/n, arcname=n)
        for n in ('ca.pem','holder.pem','holder.key'):
            archive.add(lab/'tls'/n, arcname=f'tls/{n}')
        for folder in ('public','holders'):
            for path in sorted((lab/'fixture'/folder).iterdir()):
                archive.add(path, arcname=f'{folder}/{path.name}')
    call(['scp', *opts, str(bundle), f'{TARGET}:{remote}/input.tar.gz'], 120)
    return ssh(opts, f'set -eu; cd {q(remote)}; umask 077; '
               f'printf "%s  input.tar.gz\\n" {hashlib.sha256(bundle.read_bytes()).hexdigest()} | sha256sum -c -; '
               'tar --no-same-owner --no-same-permissions -xzf input.tar.gz; '
               'chmod 600 tls/holder.key holders/*.json; rm -- input.tar.gz; '
               'df -B1 --output=avail . | tail -1')


def clock_check(client):
    bounds = []
    for _ in range(16):
        before = time.perf_counter_ns()
        stamp, _ = client.call('/p4-clock')
        after = time.perf_counter_ns()
        bounds.append((stamp['mono_ns'] - after, stamp['mono_ns'] - before))
    lower, upper = max(lo for lo, hi in bounds), min(hi for lo, hi in bounds)
    if not lower <= 0 <= upper:
        raise RuntimeError(f'Windows perf_counter domains do not agree: {lower}, {upper}')
    return {'offset_lower_ns': lower, 'offset_upper_ns': upper, 'probe_count': len(bounds)}


def trial(worker, gw, rm, progress, journal, job):
    mode, delay, interval, expected = SCENARIOS[job['scenario']]
    trial_id = job['trial_id']
    job = job | {'interval_s': interval, 'event_age_s': 4.8}
    journal.write('trial_config', **job, configured_delay_ms=delay, fault_mode=mode, expected_reason=expected)
    worker.send(job | {'op':'run'})
    ready = None
    effective = None
    recovered = None
    proof = None
    triggered = False
    observations = []
    terminal = False
    disk_guard_tripped = False
    deadline = time.monotonic()+90
    error = ''
    try:
        while time.monotonic() < deadline:
            obs = worker.next(deadline)
            kind = obs['kind']
            if obs.get('trial_id') != trial_id:
                raise RuntimeError(f'Unexpected observation for another trial: {kind}')
            if kind == 'client_trial_done':
                terminal = True
                if obs['free_bytes'] < 96*2**20:
                    disk_guard_tripped = True
                    raise RuntimeError('Pi disk crossed 96 MiB free guard')
                break
            if kind == 'client_trial_error':
                error = obs['error']
            if kind == 'rac_ready':
                ready = obs
            if kind.startswith('revoked_holder_new_rbvp_'):
                proof = obs
            if kind != 'client_probe':
                continue
            observations.append(obs)
            if not triggered:
                if not obs['read'] or ready is None:
                    raise RuntimeError(f'Pre-event probe failed: {obs}')
                triggered = True
                if job['scenario'].startswith('A'):
                    reply, _ = gw.call('/p4-risk', {'trial_id':trial_id, 'rac_id':ready['rac_id'], 'risk_bp':7000})
                    journal.write('operator_received_notice', trial_id=trial_id)
                    message = {'trial_id':trial_id, 'notice':reply['notice']}
                    if job['role_gate']:
                        bad = copy.deepcopy(message)
                        bad['notice']['body']['reason'] = 'local_invalid_signature_control'
                        result, _ = gw.call('/p4-notice', bad | {'purpose':'signature_negative_control'})
                        if result != {'applied':False,'reason':'invalid_state_notice_signature'}:
                            raise RuntimeError(f'Notice signature gate failed: {result}')
                        journal.write('notice_signature_negative_verified', trial_id=trial_id)
                    if mode == 'drop':
                        journal.write('operator_did_not_send_notice', trial_id=trial_id)
                    else:
                        if delay:
                            hold_start = time.perf_counter_ns()
                            time.sleep(delay/1000)
                            journal.write('controlled_notification_hold_ended', trial_id=trial_id,
                                          hold_start_mono_ns=hold_start, configured_delay_ms=delay)
                        journal.write('operator_notice_send', trial_id=trial_id)
                        result, _ = gw.call('/p4-notice', message)
                        journal.write('operator_notice_ack', trial_id=trial_id, **result)
                        if not result['applied']:
                            error = f'Signed notice was not applied: {result}'
                else:
                    reply, _ = rm.call('/p4-publish', {'trial_id':trial_id, 'target':job['target'],
                                                       'mode':mode, 'delay_ms':delay})
                    journal.write('operator_publish_ack', trial_id=trial_id, registry_event=reply['registry_event'])
                continue
            if not obs['read'] and obs.get('http_status') and effective is None:
                effective = obs
                if job['scenario'] != 'B3':
                    worker.send({'op':'stop'})
            if job['scenario'] == 'B3' and obs.get('reason') == 'stale_revocation_registry_version':
                recovered = obs
                worker.send({'op':'stop'})
            if job['scenario'] == 'B3' and effective and obs['request_seq']-effective['request_seq'] >= 70:
                worker.send({'op':'stop'})
    except Exception as exc:
        error = f'{type(exc).__name__}: {exc}'
    finally:
        if not terminal:
            try:
                worker.send({'op':'stop'})
                while worker.next(time.monotonic()+18)['kind'] != 'client_trial_done':
                    pass
            except (OSError, TimeoutError, RuntimeError):
                pass
    actual = effective.get('reason') if effective else None
    clean = all('error' not in row for row in observations)
    valid = bool(terminal and not error and clean and actual == expected)
    if job['scenario'] == 'B3':
        valid = valid and recovered is not None and effective.get('http_status') == 503
    if job['test_revoked_proof']:
        valid = (valid and proof is not None and proof['kind']=='revoked_holder_new_rbvp_nonpermit'
                 and proof['reason']=='RuntimeError: RBVP/PDP: deny/anoncreds_proof_invalid_or_revoked'
                 and proof['counts']['server_rbvp_verifications_acknowledged'] >= 1)
    result = {'trial_id':trial_id, 'scenario':job['scenario'], 'passed':valid, 'error':error,
              'requests':len(observations), 'first_nonread_reason':actual, 'expected_reason':expected,
              'version_rejection_after_recovery':bool(recovered),
              'post_revocation_new_rbvp':proof,
              'client_transport_error_count':sum('error' in row for row in observations)}
    journal.write('trial_complete', **result)
    progress.append(result)
    print(f'{trial_id} {job["scenario"]} passed={valid} reason={actual} probes={len(observations)} {error}', flush=True)
    if disk_guard_tripped:
        raise RuntimeError(error)
    if not triggered and job['scenario'].startswith('B'):
        raise RuntimeError('Hard trial did not trigger; cannot safely advance the next issuer target')
    return valid


def run_block(args, opts, block, plan, remote_p3, top):
    from exposure_services import EventLog
    from phase3_net.transport import Client, provision_certificates, tls_context
    lab = top/block
    lab.mkdir()
    free = int(ssh(opts, f'df -B1 --output=avail {q(PI_BASE)} | tail -1').strip())
    if free < 112*2**20:
        raise RuntimeError(f'Pi free disk before {block} only {free} bytes')
    provision_certificates(lab/'tls', [WIN])
    hard = sum(s.startswith('B') for s in plan)
    remote = ssh(opts, f'umask 077; mktemp -d {q(PI_BASE)}/phase4_XXXXXX').strip()
    if not re.fullmatch(re.escape(PI_BASE) + r'/phase4_[A-Za-z0-9]{6}', remote):
        raise RuntimeError('Unexpected Pi phase4 directory')
    journal = EventLog(lab/'operator.jsonl')
    journal.write('experiment_block', name=block, pi_phase4_dir=remote, trials=len(plan),
                  hard_target_holders=hard)
    services = []
    worker = None
    progress = []
    try:
        services.append(start(args, lab, 'registry', hard))
        services.append(start(args, lab, 'gateway', hard))
        report = transfer(opts, lab, remote)
        journal.write('pi_transfer', verified=report)
        if int(report.splitlines()[-1]) < 96*2**20:
            raise RuntimeError('Pi disk crossed 96 MiB free guard after staging')
        worker = Worker(opts, args, remote, remote_p3, lab)
        ready = worker.next(time.monotonic()+30)
        if ready['kind'] != 'pi_worker_ready':
            raise RuntimeError(f'Unexpected worker response: {ready}')
        tls = tls_context(lab/'tls', 'operator')
        with Client(GATEWAY,tls,timeout=25) as gw, Client(REGISTRY,tls,timeout=25) as rm:
            journal.write('win_perf_counter_calibration', gateway=clock_check(gw), rm=clock_check(rm))
            target = 0
            for i, scenario in enumerate(plan,1):
                if scenario.startswith('B'):
                    target += 1
                item = {'trial_id':f'{block}-{i:03d}', 'scenario':scenario,
                        'target':target if scenario.startswith('B') else 0,
                        'get_meta':i==1, 'role_gate':block=='pilot' and i==1 and scenario=='A1',
                        'test_revoked_proof':block=='pilot' and scenario=='B1' and
                        sum(x['scenario']=='B1' for x in progress)==0}
                trial(worker, gw, rm, progress, journal, item)
                dump(lab/'trial_status.json',progress)
    finally:
        if worker:
            worker.close()
        for p in reversed(services):
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=12)
        journal.write('services_stopped', pids=[p.pid for p in services])
    return progress


def pilot_measurement_gate(top):
    from analyze_exposure import calculate, one, paired_requests, records
    raw = top/'pilot'
    events = [r for f in ('gw','rm','operator','pi') for r in records(raw/f'{f}.jsonl')]
    requests = paired_requests(events)
    sync = [r for r in events if r['kind']=='gateway_registry_sync']
    calibration = one(events,'win_perf_counter_calibration')
    checks = []
    for cfg in (r for r in events if r['kind']=='trial_config'):
        trial = cfg['trial_id']
        row = calculate('pilot',cfg,[r for r in events if r.get('trial_id')==trial],
                        [r for r in requests if r['trial_id']==trial],sync,calibration)
        resolved = (all(row.get(k) is not None for k in ('old_operation_lower_ms','old_operation_upper_ms',
                                                         'estimated_mechanism_cutover_ms','bound_ms'))
                    and not any(row.get(k) for k in ('paired_disagreements','unpaired_observations',
                                                    'successful_gate_starts_after_cutover_tolerance',
                                                    'permits_after_first_refusal')))
        checks.append({'trial_id':trial, 'measurement_gate_passed':resolved, 'summary':row})
    dump(top/'pilot_measurement_gate.json',checks)
    if len(checks)!=30 or not all(r['measurement_gate_passed'] for r in checks):
        raise RuntimeError('Pilot evidence could not be reconciled; see pilot_measurement_gate.json')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source','p3','p3-published','p3-deployment','key','known','run-root'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--pi-source', required=True)
    parser.add_argument('--mode', choices=('smoke','pilot','auto','formal'), default='auto')
    args = parser.parse_args()
    for attr in ('source','p3','p3_published','p3_deployment','key','known','run_root'):
        setattr(args,attr,getattr(args,attr).resolve())
    sys.path.insert(0,str(args.p3))
    from phase3 import source
    source(args.source)
    args.run_root.mkdir(parents=True,exist_ok=False)
    opts = ssh_opts(args.key,args.known)
    remote_p3, free, probe = check(args,opts)
    dump(args.run_root/'preflight.json',{'pi_disk_free_before_bytes':free, 'remote_p3':remote_p3,
         'pi_preflight':probe, 'gateway':GATEWAY,'registry':REGISTRY,'source_manifest_sha256':MANIFEST,
         'windows': __import__('phase3_net.transport',fromlist=['host_info']).host_info()})
    print(f'Preflight: Raspberry Pi free {free/2**20:.1f} MiB; verified P3 and original source pins', flush=True)
    rng = random.Random(20261203)
    if args.mode == 'smoke':
        run_block(args,opts,'smoke',['A1','A2-100','B1','B3'],remote_p3,args.run_root)
        return
    if args.mode in ('auto','pilot'):
        cases = list(SCENARIOS)*3
        cases.remove('A1')
        rng.shuffle(cases)
        outcome = run_block(args,opts,'pilot',['A1',*cases],remote_p3,args.run_root)
        if len(outcome) != 30 or not all(row['passed'] for row in outcome):
            raise RuntimeError('Pilot gate failed; see trial_status.json and raw logs')
        pilot_measurement_gate(args.run_root)
    if args.mode in ('auto','formal'):
        for i in range(1,4):
            cases = [s for s in SCENARIOS for _ in range(2 if s=='A3' else 10)]
            rng.shuffle(cases)
            result = run_block(args,opts,f'round{i}',cases,remote_p3,args.run_root)
            if len(result) != len(cases):
                raise RuntimeError(f'Incomplete formal round {i}')
    dump(args.run_root/'complete.json',{'completed':True, 'mode':args.mode})


if __name__ == '__main__':
    main()
