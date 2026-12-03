"""Windows coordinator. Requests originate on one physical Pi over verified mTLS."""
import argparse
import hashlib
import json
import os
import queue
import random
import re
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path

HERE=Path(__file__).resolve().parent
MODS=('phase5.py','reauth_holder.py')
BASE='20261203'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','p3','p3-published','p3-deployment','p4','p4-parent','key','known','run-root'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--pi-source',required=True)
    parser.add_argument('--mode',choices=('pilot','formal','auto'),default='auto')
    a=parser.parse_args()
    for attr,val in vars(a).items():
        if isinstance(val,Path):
            setattr(a,attr,val.resolve())
    sys.path[:0]=[str(a.p4),str(a.p3)]
    from phase3 import source
    source(a.source)
    from run_exposure import check, dump, ssh, ssh_opts
    from phase3_net.transport import host_info
    opts=ssh_opts(a.key,a.known)
    a.run_root.mkdir(parents=True,exist_ok=False)
    remote_p3,free,probe=check(a,opts)
    manifest={name:digest for digest,name in (line.split('  ',1) for line in
              (a.p4_parent/'SHA256SUMS').read_text(encoding='utf-8').splitlines())}
    pinned=('phase4.py','exposure_holder.py','exposure_services.py','run_exposure.py')
    for name in pinned:
        f=a.p4/name
        if hashlib.sha256(f.read_bytes()).hexdigest()!=manifest[f'reproducibility/{name}']:
            raise RuntimeError(f'P4 source changed: {name}')
    proven=json.loads((a.p4_parent/'phase4_environment.json').read_text(encoding='utf-8'))
    remote_p4=[r['pi_phase4_dir'] for r in proven['blocks'] if r['kind']=='experiment_block'][-1]
    if not re.fullmatch(re.escape(os.getenv('RBVP_PI_BASE', '/home/lab/RBVP_RAC')) + r'/phase4_[A-Za-z0-9]{6}',remote_p4):
        raise RuntimeError('Unexpected observed P4 Pi path')
    for n in ('phase4.py','exposure_holder.py'):
        remote=ssh(opts,f'sha256sum {remote_p4}/{n}').split()[0]
        if remote!=manifest[f'reproducibility/{n}']:
            raise RuntimeError(f'P4 Pi holder file changed: {n}')
    dump(a.run_root/'environment.json',{'pi_free_bytes':free,'pi_preflight':probe,
         'pi_p3':remote_p3,'pi_p4':remote_p4,'windows':host_info(),'p4_pins':{n:manifest[f'reproducibility/{n}'] for n in pinned}})
    print(f'Preflight passed; Raspberry Pi {free/2**20:.1f} MiB free',flush=True)
    def execute(label,suite,n,hz=0,duration=0,backoff=0,seed=29):
        return block(a,opts,remote_p3,remote_p4,dict(run_id=label,suite=suite,n=n,hz=hz,
                     duration=duration,backoff_ms=backoff,seed=seed))
    if a.mode in ('pilot','auto'):
        outcomes=[]
        for n in (10,50,100):
            outcomes.append(execute(f'pilot_A_{n}','single',n))
        outcomes.append(execute('pilot_B_0','frequency',10,0,56))
        outcomes.append(execute('pilot_B_6','frequency',10,6,36))
        dump(a.run_root/'pilot_gate.json',outcomes)
        if not all(r['valid'] for r in outcomes):
            raise RuntimeError('Pilot gate did not pass. All logs retained.')
    if a.mode in ('auto','formal'):
        rng=random.Random(20261203)
        for campaign in range(1,4):
            sizes=[10,50,100]
            rng.shuffle(sizes)
            for n in sizes:
                execute(f'A_{campaign}_{n}','single',n,seed=rng.randrange(2**31))
        for campaign in range(1,4):
            modes=[(0,0),(1,0),(6,0),(6,750)]
            rng.shuffle(modes)
            for hz,backoff in modes:
                label=f'B_{campaign}_{hz}' if not backoff else f'C_{campaign}_{hz}'
                execute(label,'frequency',10,hz,140,backoff,rng.randrange(2**31))
    dump(a.run_root/'complete.json',{'complete':True,'mode':a.mode})


def spawn(a,lab,role,count):
    command=[sys.executable,'-u',str(HERE/'phase5.py'),'--source',str(a.source),'--p3',str(a.p3),
             '--p4',str(a.p4),'--lab',str(lab),'--issued',str(count),role]
    path=lab/f'{role}.log'
    with path.open('xb') as f:
        proc=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,
                              creationflags=subprocess.CREATE_NO_WINDOW,
                              env=os.environ|{'PYTHONDONTWRITEBYTECODE':'1'})
    deadline=time.monotonic()+320
    while proc.poll() is None and time.monotonic()<deadline:
        if b'Mutual TLS ready' in path.read_bytes():
            return proc
        time.sleep(.2)
    if proc.poll() is None:
        proc.terminate()
    raise RuntimeError(f'{role} unavailable: {path.read_text(encoding="utf-8",errors="replace")}')


def transfer(lab,opts,remote):
    from run_exposure import call, ssh, TARGET
    bundle=lab/'private_stage.tar.gz'
    with tarfile.open(bundle,'x:gz') as archive:
        for n in MODS:
            archive.add(HERE/n,arcname=n)
        for n in ('ca.pem','holder.pem','holder.key'):
            archive.add(lab/'tls'/n,arcname=f'tls/{n}')
        for d in ('public','holders'):
            for file in sorted((lab/'fixture'/d).iterdir()):
                archive.add(file,arcname=f'{d}/{file.name}')
    call(['scp',*opts,str(bundle),f'{TARGET}:{remote}/in.tar.gz'],120)
    checksum=hashlib.sha256(bundle.read_bytes()).hexdigest()
    return ssh(opts,f'set -eu; cd {remote}; umask 077; '
               f'printf "%s  in.tar.gz\\n" {checksum} | sha256sum -c -; '
               'tar --no-same-owner --no-same-permissions -xzf in.tar.gz; '
               'chmod 600 tls/holder.key holders/*.json; rm -- in.tar.gz; df -B1 --output=avail . | tail -1')


def worker(a,opts,remote,remote_p3,remote_p4,lab):
    from run_exposure import Worker, TARGET, GATEWAY, PI_BASE, PI_IPV4, q
    w=Worker.__new__(Worker)
    command=(f'cd {remote}; umask 077; PYTHONDONTWRITEBYTECODE=1 RBVP_PI_IPV4={q(PI_IPV4)} {PI_BASE}/.venv/bin/python -u phase5.py '
             f'--source {a.pi_source} --p3 {remote_p3} --p4 {remote_p4} --lab {remote} --gateway {GATEWAY} holder')
    w.log=(lab/'pi.jsonl').open('x',encoding='utf-8')
    w.err=(lab/'ssh.log').open('xb')
    w.proc=subprocess.Popen(['ssh','-T',*opts,TARGET,command],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                            stderr=w.err,text=True,encoding='utf-8',errors='replace',bufsize=1,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    w.queue=queue.Queue()
    w.reader=threading.Thread(target=w.receive,daemon=True)
    w.reader.start()
    return w


def await_kind(w,kind,seconds):
    deadline=time.monotonic()+seconds
    while True:
        r=w.next(deadline)
        if r['kind']==kind:
            return r


def sample(journal,procs,stop):
    import psutil
    known={}
    while not stop.is_set():
        details=[]
        for label,parent in procs.items():
            try:
                root=psutil.Process(parent.pid)
                for p in [root,*root.children(recursive=True)]:
                    proc=known.setdefault(p.pid,p)
                    if proc.is_running():
                        mem=proc.memory_info()
                        details.append(dict(role=label,pid=proc.pid,cpu_pct=proc.cpu_percent(),
                                            rss_kib=mem.rss/1024,
                                            peak_rss_kib=getattr(mem,'peak_wset',mem.rss)/1024))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        journal.write('windows_resource',processes=details,system_cpu_pct=psutil.cpu_percent())
        stop.wait(1)


def block(a,opts,remote_p3,remote_p4,job):
    from run_exposure import GATEWAY,REGISTRY,PI_BASE,ssh,dump,clock_check
    from exposure_services import EventLog
    from phase3_net.transport import Client,provision_certificates,tls_context
    lab=a.run_root/job['run_id']
    lab.mkdir()
    dump(lab/'config.json',job)
    journal=EventLog(lab/'operator.jsonl')
    n=job['n']
    spacing=60/job['hz'] if job['hz'] else None
    offsets=[] if not spacing else list(range(7,job['duration']-4,int(spacing)))
    count=n if job['suite']=='single' else n+len(offsets)+1
    free=int(ssh(opts,f'df -B1 --output=avail {PI_BASE} | tail -1').strip())
    if free<104*2**20:
        raise RuntimeError('Pi disk space below 104 MiB startup guard')
    ram_free=int(ssh(opts,'df -B1 --output=avail /dev/shm | tail -1').strip())
    if ram_free<110*2**20:
        raise RuntimeError('Pi /dev/shm below the 110 MiB staging guard')
    remote=ssh(opts,'umask 077; mktemp -d /dev/shm/phase5_XXXXXX').strip()
    if not re.fullmatch(r'/dev/shm/phase5_[A-Za-z0-9]{6}',remote):
        raise RuntimeError('Unexpected Pi stage path')
    journal.write('run_setup',**job,issued=count,pi_dir=remote,planned_offsets_s=offsets)
    procs={}
    w=None
    done=threading.Event()
    sampler=None
    try:
        provision_certificates(lab/'tls',[GATEWAY.split(':')[0]])
        procs['registry']=spawn(a,lab,'registry',count)
        procs['gateway']=spawn(a,lab,'gateway',count)
        check=transfer(lab,opts,remote)
        if int(check.splitlines()[-1])<96*2**20:
            raise RuntimeError('Pi disk below 96 MiB operating guard')
        journal.write('staging_confirmed',pi_transfer=check)
        sampler=threading.Thread(target=sample,args=(journal,procs,done),daemon=True)
        sampler.start()
        w=worker(a,opts,remote,remote_p3,remote_p4,lab)
        await_kind(w,'worker_ready',25)
        tls=tls_context(lab/'tls','operator')
        with Client(GATEWAY,tls,timeout=25) as gw,Client(REGISTRY,tls,timeout=25) as rm:
            journal.write('clock_calibration',gateway=clock_check(gw),registry=clock_check(rm))
            members=list(range(n)) if job['suite']=='single' else list(range(len(offsets)+1,len(offsets)+n+1))
            w.send({'op':'setup','holders':members})
            ready=await_kind(w,'setup_done',180)
            journal.write('setup_ready',ready=ready)
            if ready['ready']!=n:
                raise RuntimeError(f'Only {ready["ready"]}/{n} initial protected reads succeeded')
            if job['suite']=='single':
                result,_=rm.call('/p4-publish',dict(target=1,trial_id=job['run_id']+'-1',mode='normal',delay_ms=0))
                deadline=time.monotonic()+10
                seen=None
                while time.monotonic()<deadline:
                    seen,_=gw.call('/p5-state')
                    if seen['registry_event']==1:
                        break
                    time.sleep(.025)
                if seen['registry_event']!=1:
                    raise RuntimeError('No observed Gateway registry advancement')
                journal.write('coordinator_observed_registry',event=1,server=seen)
                w.send({'op':'old','event':1})
                old=await_kind(w,'old_done',45)
                journal.write('old_gate_done',result=old)
                w.send({'op':'recover','target':1,'event':1})
                restored=await_kind(w,'recover_done',170)
                outcome={'run':job['run_id'],'valid':old['old_accepted']==0 and old['old_version_denied']==n and restored['recovered']==n-1,
                         'ready':n,'restored':restored['recovered'],'old_accepted':old['old_accepted']}
            else:
                w.send(job | {'op':'load'})
                begin=await_kind(w,'load_started',8)
                base=time.perf_counter_ns()
                journal.write('demand_seen_at_coordinator',start_pi_ns=begin['start_pi_ns'],demand_anchor_win_ns=base)
                for target,offset in enumerate(offsets,1):
                    due=base+offset*1_000_000_000
                    time.sleep(max(0,(due-time.perf_counter_ns())/1e9))
                    journal.write('scheduled_publish_call',event=target,scheduled_win_ns=due,target=target)
                    rm.call('/p4-publish',dict(target=target,trial_id=f'{job["run_id"]}-{target}',mode='normal',delay_ms=0))
                await_kind(w,'load_observation_end',job['duration']+15)
                await_kind(w,'load_drained',45)
                outcome={'run':job['run_id'],'valid':True,'scheduled_events':len(offsets),'demands':n*job['duration']}
        dump(lab/'outcome.json',outcome)
        print(json.dumps(outcome),flush=True)
        return outcome
    finally:
        done.set()
        if sampler:
            sampler.join(2)
        if w:
            w.close()
        for proc in reversed(list(procs.values())):
            if proc.poll() is None:
                proc.terminate()
                proc.wait(12)
        journal.write('services_stopped',pids=[p.pid for p in procs.values()])


if __name__=='__main__':
    main()
