"""Pi device and sequential real-network measurements."""

import csv
import datetime as dt
import http.client
import json
import random
import shutil
import socket
import subprocess
import time
from pathlib import Path

from ssi_rac.access_control import DeviceSession
from ssi_rac.core import AccessContext, RAC
from ssi_rac.variants import get_scheme

from phase1_environment import collect
from .credentials import load_protocol
from .services import RESOURCE, SCHEMES
from .transport import LIMIT, json_bytes, read_json, tls_context

MODES=('cold','warm')
LENGTHS=(1,5,10,20,50)
MIN_FREE=96*2**20
KEYS=('campaign_id','phase','iteration','connection_mode','scheme','access_count')
HS_FIELDS=KEYS+('connection_index','within_session','local_ip','remote_ip','tcp_connect_ms','tls_handshake_ms',
                'protocol','cipher','tls_session_reused','status','error')
RPC_FIELDS=KEYS+('rpc_index','within_session','endpoint','connection_index','round_trip_ms','app_request_json_bytes',
                 'app_response_json_bytes','effect','reason','status','error','service_ms','registry_http_ms',
                 'registry_apply_ms','server_rbvp_verify_ms','server_pdp_ms')
SESS_FIELDS=KEYS+('complete_session_ms','first_auth_and_read_ms','protected_reads','session_status','error','failed_rpc_n',
                  'subsequent_access_n','subsequent_access_ms_json','client_rbvp_generations','client_rbvp_submissions',
                  'server_rbvp_verifications_acknowledged','server_rac_issuances_acknowledged','renewal_attempts','renewals',
                  'reauth_reasons_json','app_json_bytes_session','app_json_bytes_all','tls_handshakes_within_session',
                  'tls_handshakes_before_session','handshake_failed_n','client_cpu_ms','temp_c','cpu0_frequency_khz')
RTT_FIELDS=('campaign_id','probe','method','rtt_ms','status','error','tls_protocol')


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def ms(begin):
    return (time.perf_counter_ns()-begin)/1e6


def exc_text(exc):
    return f'{type(exc).__name__}: {exc}'


def emit(path,value):
    temp=path.with_suffix('.tmp')
    temp.write_text(json.dumps(value,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    temp.replace(path)


class Log:
    def __init__(self,path,fields):
        self.f=path.open('x',encoding='utf-8',newline='')
        self.w=csv.DictWriter(self.f,fieldnames=fields)
        self.w.writeheader()
        self.f.flush()

    def add(self,row):
        self.w.writerow(row)
        self.f.flush()

    def close(self):
        self.f.close()


class Connection:
    """A verified HTTPS connection with separately timed TCP and TLS stages."""
    def __init__(self,address,tls,key=None,handshakes=None,rpcs=None):
        self.host,p=address.rsplit(':',1)
        self.port=int(p)
        self.tls=tls
        self.http=None
        self.opened=0
        self.requested=0
        self.key=key or {}
        self.handshakes,self.rpcs=handshakes,rpcs
        self.hs_success={True:0,False:0}
        self.hs_failed=0
        self.rpc_failed=0
        self.app_bytes={True:0,False:0}
        self.protocol=None

    def close(self):
        if self.http:
            self.http.close()
            self.http=None

    def open(self,inside):
        if self.http and self.http.sock is not None:
            return
        self.close()
        self.opened+=1
        row=self.key|{'connection_index':self.opened,'within_session':inside,'remote_ip':self.host}
        raw=secure=None
        try:
            t=time.perf_counter_ns()
            raw=socket.create_connection((self.host,self.port),timeout=12)
            row['tcp_connect_ms']=ms(t)
            row['local_ip']=raw.getsockname()[0]
            raw.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            t=time.perf_counter_ns()
            secure=self.tls.wrap_socket(raw,server_hostname=self.host)
            row['tls_handshake_ms']=ms(t)
            self.protocol=secure.version()
            row.update(protocol=self.protocol,cipher=secure.cipher()[0],tls_session_reused=secure.session_reused,status='success',error='')
            self.http=http.client.HTTPSConnection(self.host,self.port,timeout=12,context=self.tls)
            self.http.sock=secure
            self.hs_success[inside]+=1
        except Exception as exc:
            row.update(status='failure',error=exc_text(exc))
            self.hs_failed+=1
            if secure is not None: secure.close()
            if raw is not None: raw.close()
            self.close()
            raise
        finally:
            if self.handshakes:
                self.handshakes.add(row)

    def call(self,path,body=None,inside=True):
        self.requested+=1
        wire=json_bytes(body) if body is not None else None
        row=self.key|{'rpc_index':self.requested,'within_session':inside,'endpoint':path}
        start=None
        try:
            self.open(inside)
            row['connection_index']=self.opened
            start=time.perf_counter_ns()
            self.http.request('POST' if wire is not None else 'GET',path,body=wire,headers={'Content-Type':'application/json'})
            row['app_request_json_bytes']=len(wire or b'')
            self.app_bytes[inside]+=len(wire or b'')
            response=self.http.getresponse()
            raw=response.read(LIMIT+1)
            if len(raw)>LIMIT:
                raise ValueError('Oversize response')
            row['app_response_json_bytes']=len(raw)
            self.app_bytes[inside]+=len(raw)
            row['round_trip_ms']=ms(start)
            result=json.loads(raw)
            if response.status!=200:
                raise RuntimeError(f'HTTP {response.status}: {result.get("error")}')
            for name in ('effect','reason','service_ms','registry_http_ms','registry_apply_ms','server_rbvp_verify_ms','server_pdp_ms'):
                if name in result:
                    row[name]=result[name]
            if result.get('effect') in ('deny','suspend','reauth','throttle'):
                row.update(status='policy_nonpermit',error='')
                self.rpc_failed+=1
            else:
                row.update(status='success',error='')
            return result
        except Exception as exc:
            row.update(connection_index=self.opened,status='failure',error=exc_text(exc))
            if start is not None and 'round_trip_ms' not in row:
                row['round_trip_ms']=ms(start)
            self.rpc_failed+=1
            self.close()
            raise
        finally:
            if self.rpcs:
                self.rpcs.add(row)


class Holder:
    def __init__(self,config):
        self.address=config['gateway']
        self.tls=tls_context(config['tls'],'holder')
        self.env,self.feed=load_protocol(config['public'],config['holder'])

    def authenticate(self,conn,scheme,counts,first_read):
        values=conn.call('/challenge',{'scheme':scheme})
        if values['registry_event']!=self.feed.event:
            snapshot=conn.call('/holder-snapshot')
            if snapshot['event']!=values['registry_event']:
                raise RuntimeError('Registry changed during challenge acquisition')
            self.feed.apply(snapshot)
        context=AccessContext(**values['context'])
        scheme_spec=get_scheme(scheme)
        counts['client_rbvp_generations']+=1
        original=self.env.generate_rbvp(context,bind_proof_context=scheme_spec.bind_proof_context)
        try:
            proof=original.rbvp
            wire={'pid':proof.pid,'ephemeral_public_key':proof.ephemeral_public_key,'context':proof.context.to_dict(),
                  'revocation_timestamp':proof.revocation_timestamp,'registry_versions':proof.registry_versions,
                  'presentation_json':proof.presentation_json(),'holder_signature':proof.holder_signature}
            counts['client_rbvp_submissions']+=1
            reply=conn.call('/auth',{'scheme':scheme,'rbvp':wire,'read':first_read})
        finally:
            self.env.release_rbvp(original.rbvp)
        counts['server_rbvp_verifications_acknowledged']+=int(reply.get('rbvp_verifications',0))
        counts['server_rac_issuances_acknowledged']+=int(reply.get('rac_issuances',0))
        if reply.get('effect') not in ('allow','shrink'):
            raise RuntimeError(f'RBVP/PDP: {reply.get("effect")}/{reply.get("reason")}')
        if first_read and reply.get('reading')!=RESOURCE:
            raise RuntimeError('Incorrect initial protected-read response')
        if not first_read and reply.get('reading') is not None:
            raise RuntimeError('Renewal unexpectedly executed a protected read')
        token=reply.get('rac')
        if not scheme_spec.full_rbvp_each_access and token is None:
            raise RuntimeError('PDP did not issue a required RAC')
        return DeviceSession(original.ephemeral_private_key,RAC(**token),scheme_spec) if token else None

    def gate(self,conn,scheme,device):
        request=device.make_request(RESOURCE['resource_id'],'read')
        return conn.call('/access',{'scheme':scheme,'access':request.to_wire_dict()})

    def session(self,key,logs):
        scheme,amount,mode=key['scheme'],key['access_count'],key['connection_mode']
        conn=Connection(self.address,self.tls,key,logs['handshake'],logs['rpc'])
        counts=dict(client_rbvp_generations=0,client_rbvp_submissions=0,server_rbvp_verifications_acknowledged=0,
                    server_rac_issuances_acknowledged=0,renewal_attempts=0,renewals=0)
        completed,first=0,None
        later,reasons=[],[]
        error=''
        start=cpu=None
        snap=system_sample()
        try:
            if mode=='warm':
                conn.call('/ping',inside=False)
            start,cpu=time.perf_counter_ns(),time.process_time_ns()
            device=self.authenticate(conn,scheme,counts,True)
            completed=1
            first=ms(start)
            for _ in range(1,amount):
                t=time.perf_counter_ns()
                if scheme==SCHEMES[0]:
                    self.authenticate(conn,scheme,counts,True)
                else:
                    reply=self.gate(conn,scheme,device)
                    if reply.get('effect')=='reauth' and reply.get('reason') in (
                        'rac_expired','stale_revocation_registry_version','registry_update_requires_reauth',
                    ):
                        reasons.append(reply['reason'])
                        counts['renewal_attempts']+=1
                        device=self.authenticate(conn,scheme,counts,False)
                        counts['renewals']+=1
                        reply=self.gate(conn,scheme,device)
                    if reply.get('effect') not in ('permit','limited_permit') or reply.get('reading')!=RESOURCE:
                        raise RuntimeError(f'PEP: {reply.get("effect")}/{reply.get("reason")}')
                completed+=1
                later.append(ms(t))
            if mode=='cold' and conn.hs_success[True]<1:
                raise RuntimeError('Cold session did not start a TLS connection')
            if mode=='warm' and conn.hs_success[False]!=1:
                raise RuntimeError('Warm session was not preconnected')
            if (mode=='cold' and conn.hs_success[True]!=1) or (mode=='warm' and conn.hs_success[True]!=0):
                raise RuntimeError('Unexpected TLS reconnect during the measured session')
        except Exception as exc:
            error=exc_text(exc)
        finally:
            wall=ms(start) if start is not None else None
            cpu_time=(time.process_time_ns()-cpu)/1e6 if cpu is not None else None
            conn.close()
        row=key|counts|snap|{'complete_session_ms':wall,'first_auth_and_read_ms':first,'protected_reads':completed,
                            'session_status':'success' if not error and completed==amount else 'failure','error':error,
                            'failed_rpc_n':conn.rpc_failed,'subsequent_access_n':len(later),
                            'subsequent_access_ms_json':json.dumps(later,separators=(',',':')),
                            'reauth_reasons_json':json.dumps(reasons,separators=(',',':')),
                            'app_json_bytes_session':conn.app_bytes[True],'app_json_bytes_all':sum(conn.app_bytes.values()),
                            'tls_handshakes_within_session':conn.hs_success[True],'tls_handshakes_before_session':conn.hs_success[False],
                            'handshake_failed_n':conn.hs_failed,'client_cpu_ms':cpu_time}
        logs['sessions'].add(row)
        return row


def system_sample():
    def value(path):
        try:return int(Path(path).read_text().strip())
        except (OSError,ValueError):return None
    temp=value('/sys/class/thermal/thermal_zone0/temp')
    return {'temp_c':temp/1000 if temp is not None else None,
            'cpu0_frequency_khz':value('/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq')}


def probes(holder,campaign,logs):
    c=Connection(holder.address,holder.tls)
    try:
        c.open(False)
        for i in range(1,11):
            t=time.perf_counter_ns()
            try:
                c.call('/ping',inside=False)
                row={'rtt_ms':ms(t),'status':'success','error':''}
            except Exception as exc:
                row={'rtt_ms':None,'status':'failure','error':exc_text(exc)}
            logs['rtt'].add({'campaign_id':campaign,'probe':i,'method':'mtls_application_echo','tls_protocol':c.protocol}|row)
    finally:
        c.close()


def icmp(host,path):
    try:
        x=subprocess.run(['ping','-n','-c','10','-W','1',host],capture_output=True,text=True,timeout=25)
        value={'exit_code':x.returncode,'stdout':x.stdout,'stderr':x.stderr}
    except (OSError,subprocess.TimeoutExpired) as exc:
        value={'exit_code':None,'error':exc_text(exc)}
    emit(path,value)


def run(config_path,output,mode):
    cfg=read_json(config_path)
    output.mkdir(parents=True,exist_ok=False)
    start=collect(output)
    disks=shutil.disk_usage(output)
    if disks.free<128*2**20:
        emit(output/'network_environment.json',{'client_start':start,'status':'insufficient_start_disk'})
        raise RuntimeError('Need 128 MiB minimum free at launch to retain the 96 MiB disk guard')
    if cfg.get('require_pi',True) and (start['machine'],start['pointer_bits'])!=('aarch64',64):
        raise RuntimeError('This campaign requires the actual ARM64 Pi')
    holder=Holder(cfg)
    connection=Connection(holder.address,holder.tls)
    try:
        server=connection.call('/meta',inside=False)
        tls_info={'version':connection.protocol,'cipher':connection.http.sock.cipher()[0],
                  'peer_cert_sha256':__import__('hashlib').sha256(connection.http.sock.getpeercert(binary_form=True)).hexdigest()}
    finally:
        connection.close()
    if cfg.get('require_pi',True) and (server['observed_client_ip']!=cfg['expected_client_ipv4'] or not server['os'].startswith('Windows')):
        raise RuntimeError('Observed network peer or server platform differs from the lab topology')
    if server['lab_events_enabled']:
        raise RuntimeError('Exposure/revocation lab events must be disabled during the formal campaign')
    environment={'client_start':start,'gateway':server,'verified_tls':tls_info,'server_address':holder.address,
                 'sha256_original_manifest':cfg['original_manifest_sha256'],'measurement_start_utc':utc()}
    emit(output/'network_environment.json',environment)
    emit(output/'network_config.json',{k:v for k,v in cfg.items() if k not in ('holder','tls','public')}|
         {'schemes':SCHEMES,'access_counts':LENGTHS,'modes':MODES,'campaigns':5,'warmups_per_group':5,'samples_per_group':30,
          'run_mode':mode,'tls_verification':'mandatory CA, hostname/IP and client certificate',
          'cold':'fresh TCP and full mTLS at first challenge; persistent within session',
          'warm':'fresh connection and verified ping before timing; persistent within session',
          'payload_accounting':'request and response JSON body octets; no HTTP/TLS/TCP/IP overhead',
          'test_resource':RESOURCE,'trace_detector':'not run; original low-risk baseline context',
          'registry_topology':'Windows RM and Windows gateway in separate processes; mTLS on Windows loopback',
          'disk_min_mib':MIN_FREE/2**20,'network_bytes_measured':False})
    icmp(holder.address.rsplit(':',1)[0],output/'network_icmp_ping.json')
    files={'handshake':('network_handshake_raw.csv',HS_FIELDS),'rpc':('network_request_raw.csv',RPC_FIELDS),
           'sessions':('network_session_raw.csv',SESS_FIELDS),'rtt':('network_rtt_raw.csv',RTT_FIELDS)}
    logs={k:Log(output/name,fields) for k,(name,fields) in files.items()}
    progress={'status':'running','completed_rounds':0,'time_utc':utc()}
    emit(output/'network_progress.json',progress)
    try:
        pilot=[]
        for i,(m,scheme,n) in enumerate([(m,s,n) for m in MODES for s,n in ((SCHEMES[0],5),(SCHEMES[1],10))],1):
            r=holder.session({'campaign_id':0,'phase':'pilot','iteration':i,'connection_mode':m,'scheme':scheme,'access_count':n},logs)
            pilot.append(r)
        ok=all(r['session_status']=='success' and r['protected_reads']==r['access_count'] for r in pilot)
        emit(output/'network_functional_tests.json',{'passed':ok,'real_network_peer':server['observed_client_ip'],
             'tls':tls_info,'tests':pilot,'verified_scope':['challenge','wire-preserved RBVP','native AnonCreds and non-revocation',
             'initial same protected response','RAC issue and PoP-protected subsequent reads','cold and warm connection gates'],
             'pilot_estimated_app_octets':sum(r['app_json_bytes_all'] for r in pilot),
             'planned_storage_budget_bytes':32*2**20})
        if not ok:
            raise RuntimeError('Real-network pilot did not pass; formal sampling not started')
        print(f'{utc()} Real-network pilot passed; four sessions',flush=True)
        if mode=='pilot':
            progress.update(status='completed_pilot',time_utc=utc())
            return
        errors=0
        for campaign in range(1,6):
            # Fresh device view and model-side randomization for every independent block.
            holder=Holder(cfg)
            probes(holder,campaign,logs)
            rng=random.Random(int(cfg['seed'])+campaign)
            for phase,total in (('warmup',5),('sample',30)):
                for i in range(1,total+1):
                    combinations=[(m,n,s) for m in MODES for n in LENGTHS for s in SCHEMES]
                    rng.shuffle(combinations)
                    for m,n,s in combinations:
                        if shutil.disk_usage(output).free<MIN_FREE:
                            raise RuntimeError('Disk guard reached; preserved available raw data')
                        r=holder.session({'campaign_id':campaign,'phase':phase,'iteration':i,
                                          'connection_mode':m,'scheme':s,'access_count':n},logs)
                        errors=errors+1 if r['session_status']!='success' else 0
                        if errors>=5:
                            raise RuntimeError('Five consecutive failures; preserved raw measurements')
                    progress.update(current_round=campaign,phase=phase,iteration=i,time_utc=utc())
                    emit(output/'network_progress.json',progress)
                    print(f'{utc()} campaign={campaign} {phase}={i}/{total} all groups logged',flush=True)
            progress['completed_rounds']=campaign
        progress.update(status='completed',time_utc=utc())
    except BaseException as exc:
        progress.update(status='failed',error=exc_text(exc),time_utc=utc())
        raise
    finally:
        for log in logs.values():log.close()
        environment['client_end']=collect(output)
        environment['measurement_end_utc']=utc()
        emit(output/'network_environment.json',environment)
        emit(output/'network_progress.json',progress)
