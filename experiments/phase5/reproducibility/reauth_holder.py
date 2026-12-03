"""One physical Pi, independent real logical Holders and fixed scheduled demand."""
import os
import concurrent.futures as cf
import itertools
import json
import random
import resource
import shutil
import sys
import threading
import time

from phase3_net.bench import Connection, Holder
from phase3_net.services import RESOURCE
from phase3_net.transport import LIMIT, host_info, json_bytes

SCHEME='adaptive_pop_dual'
LOCK=threading.Lock()


def emit(kind,**data):
    row={'kind':kind,'pi_ns':time.perf_counter_ns(),'utc_ns':time.time_ns(),**data}
    with LOCK:
        print(json_bytes(row).decode(),flush=True)


class TraceConnection(Connection):
    def __init__(self,*args):
        super().__init__(*args)
        self.tag={}
        self.last_access=None
    def call(self,path,body=None,inside=True):
        sent=time.perf_counter_ns()
        if body is not None:
            body=body | {'p5_trace':self.tag}
        try:
            result=super().call(path,body,inside)
        except Exception as exc:
            emit('auth_rpc',**self.tag,path=path,sent_ns=sent,error=f'{type(exc).__name__}: {exc}')
            raise
        if path in ('/auth','/challenge','/holder-snapshot'):
            emit('auth_rpc',**self.tag,path=path,sent_ns=sent,reason=result.get('reason'),
                 effect=result.get('effect'),gateway_event=result.get('registry_event'))
        return result

    def access(self,device,tag):
        req=device.make_request(RESOURCE['resource_id'],'read')
        data={'scheme':SCHEME,'access':req.to_wire_dict(),'p5_trace':tag}
        if self.last_access is not None and time.monotonic()-self.last_access>=10:
            self.close()
        self.open(True)
        self.http.request('POST','/access',body=json_bytes(data),headers={'Content-Type':'application/json'})
        response=self.http.getresponse()
        raw=response.read(LIMIT+1)
        if len(raw)>LIMIT:
            raise ValueError('oversize response')
        if response.will_close:
            self.close()
        self.last_access=time.monotonic()
        return response.status,json.loads(raw)


class Session:
    def __init__(self,lab,gateway,index):
        self.i=index
        self.h=Holder({'gateway':gateway,'tls':lab/'tls','public':lab/'public',
                       'holder':lab/'holders'/f'{index}.json'})
        self.conn=TraceConnection(self.h.address,self.h.tls)
        self.dev=None
        self.last_ok=None
        self.last_access_reason=None
        self.cause=None
        self.from_event=None
        self.auth_future=None
        self.access_future=None
        self.next_retry=0
        self.counter=itertools.count(1)
        self.lock=threading.Lock()

    def tag(self,phase,event=None,slot=None):
        return {'holder':self.i,'op_id':next(self.counter),'phase':phase,
                'cause':self.cause,'from_event':self.from_event,'event':event,'slot':slot}

    def authenticate(self,tag,queued,witness_delay=0):
        if witness_delay:
            time.sleep(witness_delay)
        start=time.perf_counter_ns()
        emit('auth_start',**tag,queue_enter_ns=queued,start_ns=start,
             queue_ms=(start-queued)/1e6,controlled_backoff_ms=witness_delay*1000)
        conn=TraceConnection(self.h.address,self.h.tls)
        conn.tag=tag
        counts=dict.fromkeys(('client_rbvp_generations','client_rbvp_submissions',
                              'server_rbvp_verifications_acknowledged','server_rac_issuances_acknowledged'),0)
        try:
            device=self.h.authenticate(conn,SCHEME,counts,first_read=False)
            self.dev=device
            self.cause=None
            self.from_event=None
            body=device.rac.body
            emit('auth_end',**tag,start_ns=start,success=True,authentication_ms=(time.perf_counter_ns()-start)/1e6,
                 issued_at_utc_s=body['issued_at'], expires_at_utc_s=body['expires_at'],
                 registry_versions=body['registry_dependencies'],snapshot_event=self.h.feed.event,counts=counts)
        except Exception as exc:
            emit('auth_end',**tag,start_ns=start,success=False,authentication_ms=(time.perf_counter_ns()-start)/1e6,
                 error=f'{type(exc).__name__}: {exc}',counts=counts)
        finally:
            conn.close()
            self.next_retry=time.monotonic()+.4

    def access(self,tag,due_ns=None,deadline_ns=None,update=False):
        started=time.perf_counter_ns()
        last=self.last_ok
        body=self.dev.rac.body if self.dev else {}
        base={'issued_at_utc_s':body.get('issued_at'),'expires_at_utc_s':body.get('expires_at'),
              'registry_versions':body.get('registry_dependencies'),'last_success_pi_ns':last}
        ok=False
        reason='not_sent'
        try:
            if not self.dev:
                reason='no_rac'
            elif deadline_ns and started>deadline_ns:
                reason='executor_missed_deadline'
            else:
                status,res=self.conn.access(self.dev,tag)
                reason=res.get('reason',res.get('error'))
                ok=status==200 and res.get('reading')==RESOURCE and res.get('effect') in ('permit','limited_permit')
                result={'http_status':status,'gateway_event':res.get('registry_event'),
                        'effect':res.get('effect')}
                base.update(result)
                if update and not ok and reason in ('stale_revocation_registry_version','rac_expired',
                                          'registry_update_requires_reauth','rac_suspended'):
                    self.dev=None
                    self.cause=('registry' if reason in ('stale_revocation_registry_version',
                                'registry_update_requires_reauth') else 'ttl' if reason=='rac_expired' else 'risk')
                    self.from_event=res.get('registry_event')
                    self.last_invalidation_tag=tag
        except Exception as exc:
            self.conn.close()
            reason='transport_error'
            base['error']=f'{type(exc).__name__}: {exc}'
        done=time.perf_counter_ns()
        if ok:
            self.last_ok=done
        self.last_access_reason=reason
        emit('access',**tag,**base,due_ns=due_ns,deadline_ns=deadline_ns,started_ns=started,done_ns=done,
             sent='http_status' in base or reason=='transport_error',success=ok,reason=reason,
             deadline_met=ok and (deadline_ns is None or done<=deadline_ns))
        return ok


def resources(stop):
    process_birth=time.process_time()
    while not stop.wait(2):
        emit('pi_resource',process_cpu_s=time.process_time()-process_birth,
             peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,load=os_load(),
             disk_free_bytes=shutil.disk_usage('.').free)


def os_load():
    import os
    return os.getloadavg()


def load_period(sessions,job,auth,access):
    rng=random.Random(job['seed'])
    duration=job['duration']
    use_backoff=job.get('backoff_ms',0)/1000
    start=time.perf_counter_ns()
    emit('load_started',start_pi_ns=start,duration_s=duration,slots_per_holder=duration,
         holder_count=len(sessions),deadline_ms=800,backoff_ms=use_backoff*1000)
    for slot in range(duration):
        future={}
        due=start+slot*1_000_000_000
        if time.perf_counter_ns()<due:
            time.sleep((due-time.perf_counter_ns())/1e9)
        if shutil.disk_usage('.').free<96*2**20:
            raise RuntimeError('Pi free disk crossed guard')
        ordered=sessions[slot%len(sessions):]+sessions[:slot%len(sessions)]
        for h in ordered:
            # At most one outstanding scheduled access and auth operation for a logical holder.
            pending_access=h.access_future and not h.access_future.done()
            pending_auth=h.auth_future and not h.auth_future.done()
            tag=h.tag('frequency',slot=slot)
            if pending_auth or pending_access or not h.dev:
                reason='auth_pending' if pending_auth else 'access_pending' if pending_access else 'no_rac'
                emit('access',**tag,due_ns=due,deadline_ns=due+800_000_000,sent=False,success=False,
                     deadline_met=False,reason=reason)
            else:
                h.access_future=access.submit(h.access,tag,due,due+800_000_000,True)
                future[h.access_future]=h
            if not h.dev and not pending_auth and not pending_access and time.monotonic()>=h.next_retry:
                q=time.perf_counter_ns()
                tag=h.tag('frequency')
                h.auth_future=auth.submit(h.authenticate,tag,q,rng.uniform(0,use_backoff)
                                          if h.cause=='registry' else 0)
        # Process early denials promptly in the same demand slot. Late results are reevaluated next slot.
        if future:
            completed,_=cf.wait(future,timeout=max(0,(due+500_000_000-time.perf_counter_ns())/1e9))
            for done in completed:
                done.result()
                h=future[done]
                if not h.dev and (not h.auth_future or h.auth_future.done()) and time.monotonic()>=h.next_retry:
                    h.auth_future=auth.submit(h.authenticate,h.tag('frequency'),time.perf_counter_ns(),
                                              rng.uniform(0,use_backoff) if h.cause=='registry' else 0)
    due=start+duration*1_000_000_000
    time.sleep(max(0,(due-time.perf_counter_ns())/1e9))
    emit('load_observation_end',end_pi_ns=due)
    for h in sessions:
        for job in (h.access_future,h.auth_future):
            if job:
                job.result()
    emit('load_drained')


def run(lab,gateway):
    stop=threading.Event()
    threading.Thread(target=resources,args=(stop,),daemon=True).start()
    sessions=[]
    emit('worker_ready',host=host_info(),disk_free_bytes=shutil.disk_usage(lab).free)
    try:
        with cf.ThreadPoolExecutor(max_workers=4) as auth, cf.ThreadPoolExecutor(max_workers=12) as access:
            for line in sys.stdin:
                job=json.loads(line)
                action=job['op']
                if action=='setup':
                    sessions=[Session(lab,gateway,i) for i in job['holders']]
                    meta=sessions[0].conn.call('/meta')
                    if job.get('real_pi',True) and (meta['observed_client_ip']!=os.getenv('RBVP_PI_IPV4', '192.0.2.10')
                                                    or sessions[0].conn.protocol!='TLSv1.3'):
                        raise RuntimeError('Unexpected Pi IP or TLS')
                    emit('gateway_verified',observed_client_ip=meta['observed_client_ip'],tls=sessions[0].conn.protocol)
                    sessions[0].conn.close()
                    jobs=[auth.submit(h.authenticate,h.tag('initial'),time.perf_counter_ns()) for h in sessions]
                    for f in jobs:
                        f.result()
                    jobs=[access.submit(h.access,h.tag('pre_event')) for h in sessions]
                    ready=sum(f.result() for f in jobs)
                    emit('setup_done',ready=ready,requested=len(sessions),
                         time_spread_s=(max(h.dev.rac.body['issued_at'] for h in sessions if h.dev)-
                                        min(h.dev.rac.body['issued_at'] for h in sessions if h.dev)) if ready else None)
                elif action=='old':
                    jobs=[access.submit(h.access,h.tag('old',job['event'])) for h in sessions]
                    accepted=sum(f.result() for f in jobs)
                    emit('old_done',old_accepted=accepted,old_version_denied=sum(
                         h.last_access_reason=='stale_revocation_registry_version' for h in sessions))
                elif action=='recover':
                    tasks=[]
                    for h in sessions:
                        h.cause='revoked_control' if h.i==job['target'] else 'registry'
                        h.from_event=job['event']
                        h.dev=None
                        tasks.append((h,auth.submit(h.authenticate,h.tag('single_reauth',job['event']),
                                       time.perf_counter_ns())))
                    reads=[]
                    owners={f:h for h,f in tasks}
                    for future in cf.as_completed(owners):
                        future.result()
                        h=owners[future]
                        reads.append(access.submit(h.access,h.tag('first_recovery',job['event'])))
                    emit('recover_done',recovered=sum(f.result() for f in reads))
                elif action=='load':
                    load_period(sessions,job,auth,access)
                elif action=='quit':
                    break
                else:
                    raise ValueError(f'Unrecognized op: {action}')
    finally:
        stop.set()
        for h in sessions:
            h.conn.close()
