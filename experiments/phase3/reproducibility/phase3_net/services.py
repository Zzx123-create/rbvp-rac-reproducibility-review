"""Separate Windows registry and gateway processes using the original protocol."""

import json
import re
import threading
import time
from pathlib import Path

from anoncreds import AnoncredsError, Presentation
from ssi_rac.access_control import PDP, PEP
from ssi_rac.core import AccessContext, AccessRequest, RAC, RBVP, SoftRevocationNotice
from ssi_rac.variants import get_scheme

from .credentials import load_protocol
from .transport import Client, RequestError, host_info, ms, read_json, require_role

SCHEMES = ('full_rbvp_each_access', 'adaptive_pop_dual')
RESOURCE = {'resource_id': 'sensor/temperature', 'value_c': 22}


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('Duplicate member in AnonCreds JSON')
            result[key] = value
        return result

    def bad(token):
        raise ValueError(f'Invalid JSON constant: {token}')

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)


class ExactProof:
    """Expose signed JSON octets to V4.1.0, delegate verification to its native proof."""

    def __init__(self, raw):
        if not isinstance(raw, str) or len(raw.encode('utf-8')) > 2 * 1024 * 1024:
            raise ValueError('Invalid presentation encoding')
        parsed = strict_json(raw)
        self.native = Presentation.load(raw)
        if strict_json(self.native.to_json()) != parsed:
            raise ValueError('Native presentation differs from the signed JSON object')
        self.raw = raw

    @property
    def handle(self):
        return self.native.handle

    def verify(self, *args, **kwargs):
        return self.native.verify(*args, **kwargs)

    def to_dict(self):
        return self.native.to_dict()

    def to_json(self):
        return self.raw


class Registry:
    def __init__(self, directory, events):
        self.path = Path(directory)
        self.lock = threading.Lock()
        self.snapshot = read_json(self.path / '0.json')
        self.events = events

    def dispatch(self, path, peer, data, peer_ip):
        require_role(peer, 'gateway', 'operator')
        if path == '/meta' and data is None:
            return host_info() | {'tcp_peer_ip': peer_ip, 'lab_events_enabled': self.events}
        with self.lock:
            if path == '/snapshot' and data is None:
                return self.snapshot
            if path == '/publish' and data is not None and self.events:
                require_role(peer, 'operator')
                number = int(data['event'])
                if number != self.snapshot['event'] + 1 or not (self.path / f'{number}.json').exists():
                    raise RequestError(409, 'expected_next_issuer_signed_event')
                self.snapshot = read_json(self.path / f'{number}.json')
                return {'event': number, 'published_utc_ns': time.time_ns(), 'published_mono_ns': time.perf_counter_ns()}
        raise RequestError(404, 'unknown_route')


class Gateway:
    def __init__(self, public, registry, tls, poll_s, max_stale_s, events):
        self.env, self.feed = load_protocol(public)
        self.registry = Client(registry, tls)
        self.poll_s, self.max_stale_s, self.events = poll_s, max_stale_s, events
        self.lock, self.pull_lock = threading.RLock(), threading.Lock()
        self.last_refresh = None
        self.challenges = {}
        self.policies = {}
        for name in SCHEMES:
            pdp = PDP(get_scheme(name))
            self.policies[name] = pdp, PEP(pdp.public_key, pdp.scheme)
        self.refresh()
        threading.Thread(target=self.monitor, daemon=True).start()

    def refresh(self):
        with self.pull_lock:
            snapshot, transport = self.registry.call('/snapshot')
            start = time.perf_counter_ns()
            with self.lock:
                self.feed.apply(snapshot)
                self.last_refresh = time.monotonic()
            return {'registry_http_ms': transport['wall_ms'], 'registry_apply_ms': ms(start),
                    'registry_event': snapshot['event']}

    def monitor(self):
        while True:
            time.sleep(self.poll_s)
            try:
                self.refresh()
            except (OSError, ValueError, RuntimeError) as exc:
                print(f'Registry refresh failed: {exc}', flush=True)

    def protected_read(self, context):
        if (context.resource_id, context.action) != (RESOURCE['resource_id'], 'read'):
            raise RequestError(403, 'unsupported_resource')
        return dict(RESOURCE)

    def dispatch(self, path, peer, data, peer_ip):
        if path in ('/risk-update', '/soft-revoke', '/apply-notice'):
            require_role(peer, 'operator')
            if not self.events or data is None:
                raise RequestError(404, 'lab_events_disabled')
            with self.lock:
                pdp, pep = self.policies[data['scheme']]
                if path == '/risk-update':
                    notice = pdp.issue_runtime_risk_notice(data['rac_id'], int(data['risk_bp']))
                    result = {'notice': notice.to_wire_dict() if notice else None}
                elif path == '/soft-revoke':
                    notice = pdp.issue_soft_revocation_notice(data['rac_id'])
                    result = {'notice': notice.to_wire_dict()}
                else:
                    ok, reason = pep.apply_state_notice(SoftRevocationNotice(**data['notice']))
                    result = {'applied': ok, 'reason': reason}
                return result | {'event_utc_ns': time.time_ns(), 'event_mono_ns': time.perf_counter_ns()}
        require_role(peer, 'holder')
        if path == '/ping' and data is None:
            return {'ok': True}
        if path == '/meta' and data is None:
            with self.pull_lock:
                rm, _ = self.registry.call('/meta')
            return host_info() | {'observed_client_ip': peer_ip, 'role': 'Verifier/PDP/PEP',
                                  'windows_registry': rm, 'registry_mode': 'loopback_mtls_lookup_before_auth_and_poll',
                                  'registry_poll_s': self.poll_s, 'max_stale_s': self.max_stale_s,
                                  'lab_events_enabled': self.events}
        if path == '/holder-snapshot' and data is None:
            self.refresh()
            with self.lock:
                return self.feed.previous
        if data is None:
            raise RequestError(404, 'unknown_route')
        start = time.perf_counter_ns()
        stages = self.refresh() if path == '/challenge' else {}
        with self.lock:
            if time.monotonic() - self.last_refresh > self.max_stale_s:
                raise RequestError(503, 'stale_registry_cache')
            pdp, pep = self.policies[data['scheme']]
            if path == '/challenge':
                now = time.monotonic()
                self.challenges = {k: v for k, v in self.challenges.items() if now - v[0] < 120}
                if len(self.challenges) >= 4096:
                    raise RequestError(503, 'challenge_capacity')
                pdp.cleanup_expired()
                ctx = self.env.new_context()
                self.challenges[ctx.nonce] = (now, data['scheme'], ctx)
                result = {'context': ctx.to_dict(), 'registry_event': self.feed.event}
            elif path == '/auth':
                result = self.authenticate(data, pdp)
            elif path == '/access':
                packet = data['access']
                req = AccessRequest(RAC(**packet['rac']), packet['request'], packet['holder_signature'], packet['payload'])
                effect, reason = pep.verify_and_enforce(req, self.env.registry_versions)
                reading = None
                if effect in ('permit', 'limited_permit'):
                    if (req.request.get('resource_id'), req.request.get('action')) != (RESOURCE['resource_id'], 'read'):
                        raise RequestError(403, 'unsupported_resource')
                    reading = dict(RESOURCE)
                result = {'effect': effect, 'reason': reason, 'reading': reading, 'pep_evaluations': 1,
                          'registry_event': self.feed.event}
            else:
                raise RequestError(404, 'unknown_route')
            return result | {'service_ms': ms(start), **stages}

    def authenticate(self, data, pdp):
        wire = data['rbvp']
        ctx = AccessContext(**wire['context'])
        stored = self.challenges.pop(ctx.nonce, None)
        if stored is None or stored[1] != data['scheme']:
            return {'effect': 'deny', 'reason': 'unknown_challenge_or_scheme', 'rbvp_verifications': 0}
        try:
            proof = ExactProof(wire['presentation_json'])
        except (AnoncredsError, ValueError):
            return {'effect': 'deny', 'reason': 'invalid_presentation_encoding', 'rbvp_verifications': 0}
        rbvp = RBVP(wire['pid'], wire['ephemeral_public_key'], ctx, wire['revocation_timestamp'],
                    wire['registry_versions'], proof, wire['holder_signature'])
        try:
            started = time.perf_counter_ns()
            ok, auth, reason = self.env.verify_rbvp(rbvp, stored[2], bind_proof_context=pdp.scheme.bind_proof_context)
            checked = ms(started)
            stages = {'rbvp_verifications': 1, 'server_rbvp_verify_ms': checked}
            if not ok or auth is None:
                return stages | {'effect': 'deny', 'reason': reason, 'rac_issuances': 0}
            begin = time.perf_counter_ns()
            if pdp.scheme.full_rbvp_each_access:
                decision, rac = pdp.decide(auth), None
            else:
                decision, rac = pdp.issue_rac(auth)
            assigned = ms(begin)
            read = self.protected_read(ctx) if decision.effect in ('allow', 'shrink') and data.get('read', True) is True else None
            return stages | {'effect': decision.effect, 'reason': decision.reason, 'reading': read,
                             'rac': rac.to_wire_dict() if rac else None, 'rac_issuances': int(rac is not None),
                             'server_pdp_ms': assigned}
        finally:
            self.env.release_rbvp(rbvp)
