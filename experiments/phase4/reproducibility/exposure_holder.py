"""Drive genuine V4.1.0 holder sessions from a Raspberry Pi."""
import os
import json
import queue
import shutil
import sys
import threading
import time

from phase3_net.bench import Connection, Holder
from phase3_net.services import RESOURCE
from phase3_net.transport import LIMIT, host_info, json_bytes

SCHEME = 'adaptive_pop_dual'


def emit(**row):
    print(json_bytes(row).decode('utf-8'), flush=True)


class ProbeConnection(Connection):
    def call_access(self, body):
        wire = json_bytes(body)
        self.open(True)
        self.http.request('POST', '/access', body=wire, headers={'Content-Type': 'application/json'})
        response = self.http.getresponse()
        raw = response.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError('Oversize access response')
        result = json.loads(raw)
        if response.will_close:
            self.close()
        return response.status, result


def session(lab, gateway, job, stop):
    trial = job['trial_id']
    holder = Holder({'gateway': gateway, 'tls': lab/'tls', 'public': lab/'public',
                     'holder': lab/'holders'/f"{job['target']}.json"})
    conn = ProbeConnection(holder.address, holder.tls)
    try:
        meta = conn.call('/meta') if job.get('get_meta') else None
        if meta is not None:
            if meta['observed_client_ip'] != os.getenv('RBVP_PI_IPV4', '192.0.2.10') or conn.protocol != 'TLSv1.3':
                raise RuntimeError(f'Unexpected real network endpoints or TLS: {meta["observed_client_ip"]}/{conn.protocol}')
            emit(kind='pi_environment', trial_id=trial, pi=host_info(), gateway=meta, protocol=conn.protocol)
        if job.get('role_gate'):
            try:
                conn.call('/p4-risk', {'trial_id': trial})
            except RuntimeError as exc:
                if 'HTTP 403: role_not_authorized' not in str(exc):
                    raise
                emit(kind='holder_control_role_rejected', trial_id=trial, reason=str(exc))
            else:
                raise RuntimeError('Holder could reach an operator endpoint')
        counts = dict.fromkeys(('client_rbvp_generations', 'client_rbvp_submissions',
                                'server_rbvp_verifications_acknowledged', 'server_rac_issuances_acknowledged'), 0)
        device = holder.authenticate(conn, SCHEME, counts, first_read=True)
        rac = device.rac.body
        emit(kind='rac_ready', trial_id=trial, rac_id=rac['rac_id'], expires_at_utc_s=rac['expires_at'],
             issued_at_utc_s=rac['issued_at'], registry_versions=rac['registry_dependencies'], counts=counts,
             client_mono_ns=time.perf_counter_ns(), tls=conn.protocol)
        if stop.wait(job['event_age_s']):
            return
        now = due = time.perf_counter()
        deadline = now + 62
        first_refusal = False
        while not stop.is_set() and time.perf_counter() < deadline:
            if stop.wait(max(0, due - time.perf_counter())):
                break
            request = device.make_request(RESOURCE['resource_id'], 'read')
            seq = request.request['seq']
            started = time.perf_counter_ns()
            row = {'kind': 'client_probe', 'trial_id': trial, 'request_seq': seq,
                   'client_send_mono_ns': started}
            try:
                status, resp = conn.call_access({'scheme': SCHEME, 'access': request.to_wire_dict(), 'trial_id': trial})
                success = resp.get('reading') == RESOURCE and resp.get('effect') in ('permit', 'limited_permit')
                row.update(http_status=status, effect=resp.get('effect'), reason=resp.get('reason', resp.get('error')),
                           read=success, registry_event=resp.get('registry_event'))
            except Exception as exc:
                conn.close()
                row.update(error=f'{type(exc).__name__}: {exc}', read=False)
            row['client_receive_mono_ns'] = time.perf_counter_ns()
            emit(**row)
            if not row['read'] and row.get('http_status') in (200, 503):
                first_refusal = True
            interval = job['interval_s'] if not first_refusal else max(.12, job['interval_s'])
            due = max(due + interval, time.perf_counter())
        if job.get('test_revoked_proof') and first_refusal:
            try:
                holder.authenticate(conn, SCHEME, counts, first_read=True)
            except Exception as exc:
                emit(kind='revoked_holder_new_rbvp_nonpermit', trial_id=trial,
                     reason=f'{type(exc).__name__}: {exc}', counts=counts)
            else:
                emit(kind='revoked_holder_new_rbvp_unexpected_success', trial_id=trial, counts=counts)
    finally:
        conn.close()


def run(lab, gateway):
    free = shutil.disk_usage(lab).free
    if free < 96 * 2**20:
        raise RuntimeError(f'Pi free space below 96 MiB: {free}')
    jobs = queue.Queue()
    stop = threading.Event()

    def read_input():
        for line in sys.stdin:
            job = json.loads(line)
            if job['op'] == 'stop':
                stop.set()
            else:
                jobs.put(job)
        stop.set()
        jobs.put({'op': 'exit'})

    threading.Thread(target=read_input, daemon=True).start()
    emit(kind='pi_worker_ready', free_bytes=free)
    while True:
        job = jobs.get()
        if job['op'] == 'exit':
            return
        stop.clear()
        try:
            session(lab, gateway, job, stop)
        except Exception as exc:
            emit(kind='client_trial_error', trial_id=job['trial_id'], error=f'{type(exc).__name__}: {exc}')
        finally:
            emit(kind='client_trial_done', trial_id=job['trial_id'], free_bytes=shutil.disk_usage(lab).free)
