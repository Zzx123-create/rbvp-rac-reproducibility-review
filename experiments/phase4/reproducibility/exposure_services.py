"""P4 instrumentation around P3 mTLS services and V4.1.0 enforcement."""
import os
import shutil
import threading
import time

from ssi_rac.anoncreds_system import AnonCredsSSIEnvironment, SignedRevocationState
from ssi_rac.core import SoftRevocationNotice, canonical_json, public_key_b64, sign_b64

from phase3_net.services import Gateway
from phase3_net.transport import RequestError, host_info, json_bytes, ms, require_role, write_private

SCHEME = 'adaptive_pop_dual'


def clock():
    before = time.perf_counter_ns()
    utc = time.time_ns()
    after = time.perf_counter_ns()
    return {'mono_ns': (before + after) // 2, 'utc_ns': utc, 'sample_ns': after - before}


class EventLog:
    def __init__(self, path):
        self.stream = path.open('xb', buffering=128 * 1024)
        self.lock = threading.Lock()

    def write(self, kind, stamp=None, **fields):
        row = {'kind': kind, **(stamp or clock()), **fields}
        with self.lock:
            self.stream.write(json_bytes(row) + b'\n')
            self.stream.flush()
        return row


class OnlineRegistry:
    """Keep the original issuer in the RM process, advancing one live Sta registry."""
    def __init__(self, lab, hard_holders, formal, events):
        self.events = events
        self.lock = threading.Lock()
        self.update_lock = threading.Lock()
        self.event = 0
        self.mode = 'normal'
        self.until = 0
        self.trial = ''
        self.delivered = set()
        self.block_logged = set()
        fixture = lab / 'fixture'
        (fixture / 'public').mkdir(parents=True)
        (fixture / 'holders').mkdir()
        attrs, capacity = min(formal['attributes_per_vc']), int(formal['revocation_capacity'])
        assert 1 + hard_holders < capacity
        self.events.write('issuer_provision_begin', holders=hard_holders+1, capacity=capacity, attrs=attrs)
        env = self.env = AnonCredsSSIEnvironment(attrs, capacity, hard_holders+1, work_dir=str(fixture))
        public = {'issuer_id': env.issuer_id, 'attributes_per_vc': attrs, 'capacity': capacity,
                  'rm_key': public_key_b64(env.revocation_manager_public_key), 'artifacts': {}}
        for kind, art in env.artifacts.items():
            shutil.copyfile(art.tails_path, fixture / 'public' / f'{kind}.tails')
            item = {key: getattr(art, key) for key in ('schema_id', 'cred_def_id', 'rev_reg_id')}
            item.update({key: getattr(art, key).to_json() for key in ('schema', 'cred_def', 'rev_reg_def')})
            public['artifacts'][kind] = item
        write_private(fixture / 'public' / 'protocol.json', json_bytes(public))
        for index, device in enumerate(env.devices):
            holder = {'device_id': device.device_id, 'link_secret': device.link_secret,
                      'indices': device.revocation_indices,
                      'states': {k: v.to_json() for k, v in device.revocation_states.items()},
                      'credentials': {k: v.to_json() for k, v in device.credentials.items()}}
            write_private(fixture / 'holders' / f'{index}.json', json_bytes(holder))
        body = env._revocation_state_payload('Sta', env.current_timestamp)
        sig = sign_b64(env.revocation_manager_private_key, canonical_json(body))
        self.snapshot = self.pack(SignedRevocationState(body, sig), 0)
        write_private(fixture / 'public' / 'initial.json', json_bytes(self.snapshot))
        self.events.write('issuer_provision_end', registry_versions=env.registry_versions)

    def pack(self, signed, event):
        return {'event': event, 'payload': signed.payload, 'signature': signed.signature,
                'lists': {a.rev_reg_id: a.status_list.to_json() for a in self.env.artifacts.values()}}

    def publish(self, data):
        target = int(data['target'])
        trial = data['trial_id']
        mode, delay = data['mode'], int(data['delay_ms'])
        if mode not in ('normal', 'delay', 'unavailable') or not 0 <= delay <= 5000:
            raise RequestError(400, 'invalid_fault_configuration')
        with self.update_lock:
            with self.lock:
                if target != self.event+1 or not 1 <= target < len(self.env.devices):
                    raise RequestError(409, 'target_must_be_next_unused_holder')
            start = self.events.write('hard_revoke_trigger', trial_id=trial, registry_event=target,
                                      controlled_delay_ms=delay, fault_mode=mode,
                                      prior_registry_versions=self.env.registry_versions)
            original = self.env.artifacts['Sta']
            index = self.env.devices[target].revocation_indices['Sta']
            previous = original.status_list.to_dict()['revocationList'][index]
            timing = self.env.hard_revoke('Sta', target_device_index=target).to_dict()
            native = self.events.write('hard_revoke_native_and_signature_done', trial_id=trial,
                                       registry_event=target, native_timing_ms=timing)
            actual = self.env.artifacts['Sta'].status_list.to_dict()['revocationList'][index]
            if [previous, actual] != [0, 1]:
                raise RuntimeError('The native status bit did not advance 0 to 1')
            new = self.pack(self.env.latest_signed_revocation_state(), target)
            with self.lock:
                self.event = target
                self.trial = trial
                self.mode = mode
                self.snapshot = new
                published = clock()
                self.until = published['mono_ns'] + delay * 1_000_000
            self.events.write('registry_published', published, trial_id=trial, registry_event=target,
                              registry_versions=self.env.registry_versions, sta_revocation_index=index,
                              before_bit=previous, after_bit=actual, controlled_delay_ms=delay,
                              scheduled_release_mono_ns=self.until)
            return {'trigger': start, 'native_and_signature_done': native, 'published': published,
                    'registry_event': target, 'registry_versions': self.env.registry_versions}

    def dispatch(self, path, peer, data, peer_ip):
        if path == '/p4-clock' and data is None:
            require_role(peer, 'operator')
            return clock()
        if path == '/p4-publish' and data is not None:
            require_role(peer, 'operator')
            return self.publish(data)
        require_role(peer, 'gateway')
        if path == '/meta' and data is None:
            return host_info() | {'tcp_peer_ip': peer_ip, 'lab_events_enabled': True}
        if path != '/snapshot' or data is not None:
            raise RequestError(404, 'unknown_route')
        while True:
            with self.lock:
                remaining = self.until - time.perf_counter_ns()
                event, trial = self.event, self.trial
                if self.mode == 'normal' or remaining <= 0:
                    if event and event not in self.delivered:
                        self.delivered.add(event)
                        self.events.write('rm_first_new_snapshot_response', trial_id=trial, registry_event=event)
                    return self.snapshot
                if event not in self.block_logged:
                    self.block_logged.add(event)
                    self.events.write('rm_first_snapshot_fault', trial_id=trial, registry_event=event,
                                      fault_mode=self.mode)
                if self.mode == 'unavailable':
                    raise RequestError(503, 'p4_controlled_snapshot_unavailable')
            time.sleep(remaining / 1e9)


class ExposureGateway(Gateway):
    def __init__(self, lab, registry_addr, tls, events):
        self.event_log = events
        self.refresh_id = 0
        super().__init__(lab / 'fixture/public', registry_addr, tls, .5, 3.0, events=False)

    def refresh(self):
        with self.pull_lock:
            started = clock()
            self.refresh_id += 1
            identity = self.refresh_id
            try:
                snapshot, transport = self.registry.call('/snapshot')
                reply = clock()
                start = reply['mono_ns']
                with self.lock:
                    old = self.feed.event
                    self.feed.apply(snapshot)
                    applied = clock()
                    self.last_refresh = time.monotonic()
                    self.last_refresh_clock = clock()
                    self.last_refresh_id = identity
                    versions = self.env.registry_versions
                self.event_log.write('gateway_registry_sync', applied, refresh_id=identity,
                                     sync_start_mono_ns=started['mono_ns'], sync_reply_mono_ns=reply['mono_ns'],
                                     registry_event=snapshot['event'],
                                     prior_registry_event=old, registry_versions=versions)
            except (OSError, ValueError, RuntimeError) as exc:
                self.event_log.write('gateway_registry_sync_error', refresh_id=identity,
                                     sync_start_mono_ns=started['mono_ns'], error=str(exc))
                raise
            return {'registry_http_ms': transport['wall_ms'], 'registry_apply_ms': ms(start),
                    'registry_event': snapshot['event']}

    def control(self, path, data, received):
        trial = data['trial_id']
        with self.lock:
            pdp, pep = self.policies[SCHEME]
            if path == '/p4-risk':
                rac_id = data['rac_id']
                expiry = int(pdp.active_racs[rac_id].body['expires_at'])
                self.event_log.write('risk_input_received', received, trial_id=trial,
                                     score_bp=int(data['risk_bp']), rac_expiry_utc_s=expiry)
                original = pdp.issue_state_notice
                decision = None

                def measured_issue(*args, **kwargs):
                    nonlocal decision
                    decision = clock()
                    return original(*args, **kwargs)

                pdp.issue_state_notice = measured_issue
                try:
                    notice = pdp.issue_runtime_risk_notice(rac_id, int(data['risk_bp']))
                    generated = clock()
                finally:
                    del pdp.issue_state_notice
                if notice is None or decision is None:
                    raise RequestError(409, 'no_policy_notice')
                self.event_log.write('pdp_decision', decision, trial_id=trial,
                                     status=notice.body['status'], reason=notice.body['reason'])
                self.event_log.write('pdp_signed_notice_generated', generated, trial_id=trial,
                                     status=notice.body['status'], reason=notice.body['reason'])
                return {'notice': notice.to_wire_dict(), 'expiry': expiry}
            self.event_log.write('pep_notice_received', received, trial_id=trial,
                                 purpose=data.get('purpose', 'measurement'))
            ok, reason = pep.apply_state_notice(SoftRevocationNotice(**data['notice']))
            done = clock()
            self.event_log.write('pep_notice_applied', done, trial_id=trial, applied=ok,
                                 reason=reason, purpose=data.get('purpose', 'measurement'))
            return {'applied': ok, 'reason': reason}

    def dispatch(self, path, peer, data, peer_ip):
        received = clock()
        if path == '/p4-clock' and data is None:
            require_role(peer, 'operator')
            return received
        if path in ('/p4-risk', '/p4-notice') and data is not None:
            require_role(peer, 'operator')
            if peer_ip not in ('127.0.0.1', os.getenv('RBVP_WIN_IPV4', '192.0.2.20')):
                raise RequestError(403, 'control_requires_local_operator')
            return self.control(path, data, received)
        if path != '/access' or data is None or 'trial_id' not in data:
            return super().dispatch(path, peer, data, peer_ip)
        require_role(peer, 'holder')
        with self.lock:
            begin = clock()
            before_refresh = self.last_refresh_id
            last_ok = self.last_refresh_clock
            registry_event = self.feed.event
            registry_versions = self.env.registry_versions
            try:
                result = super().dispatch(path, peer, data, peer_ip)
                status, reason = 200, result['reason']
                effect, read = result['effect'], result['reading'] is not None
            except RequestError as exc:
                status, reason = exc.status, str(exc)
                raise
            finally:
                end = clock()
                if 'status' in locals():
                    self.event_log.write('gateway_access', end, trial_id=data['trial_id'],
                                         request_seq=data['access']['request']['seq'], received_mono_ns=received['mono_ns'],
                                         gate_start_mono_ns=begin['mono_ns'], gate_start_utc_ns=begin['utc_ns'],
                                         gate_start_sample_ns=begin['sample_ns'], http_status=status,
                                         effect=locals().get('effect', ''), reason=reason, read=locals().get('read', False),
                                         registry_event=registry_event, registry_versions=registry_versions,
                                         last_refresh_id=before_refresh, last_refresh_mono_ns=last_ok['mono_ns'],
                                         rac_expiry_utc_s=int(data['access']['rac']['body']['expires_at']))
        return result
