"""Run the original RBVP-RAC on one host: functional check and small smoke sample."""

import argparse
import csv
import hashlib
import json
import math
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

OPS = ('rbvp_generation', 'rbvp_verification', 'rac_issuance', 'rac_request_generation', 'rac_request_verification')
WARMUP = 5
SAMPLES = 10
RAW_FIELDS = ('phase', 'iteration', 'operation', 'status', 'wall_ms', 'cpu_ms', 'process_peak_rss_kib_cumulative', 'details')
SUMMARY_FIELDS = ('operation', 'planned_warmups', 'planned_samples', 'actual_warmups', 'actual_samples',
                  'successes', 'failures', 'skipped', 'status', 'wall_mean_ms', 'wall_median_ms',
                  'wall_p95_nearest_rank_ms', 'wall_min_ms', 'wall_max_ms', 'cpu_mean_ms', 'cpu_max_ms',
                  'process_peak_rss_kib_cumulative_max')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def peak_rss():
    if not sys.platform.startswith('linux'):
        return None
    import resource
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)


def ensure(value, message):
    if not value:
        raise RuntimeError(message)


def emit_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as output:
        json.dump(value, output, ensure_ascii=False, indent=2)
        output.write('\n')


def verify_inventory(source, manifest):
    for line in manifest.read_text(encoding='utf-8').splitlines():
        checksum, name = line.split('  ', 1)
        ensure(sha(source / name) == checksum, f'Original source digest mismatch: {name}')


def failure(exc):
    return f'{type(exc).__name__}: {exc}'


def measure(operation, phase, iteration, func, rows, writer, output):
    wall = time.perf_counter_ns()
    cpu = time.process_time_ns()
    status, details = 'success', ''
    try:
        return func()
    except Exception as exc:
        status, details = 'failure', failure(exc)
        raise
    finally:
        cpu_ms = (time.process_time_ns() - cpu) / 1e6
        wall_ms = (time.perf_counter_ns() - wall) / 1e6
        row = {'phase': phase, 'iteration': iteration, 'operation': operation, 'status': status,
               'wall_ms': wall_ms, 'cpu_ms': cpu_ms, 'process_peak_rss_kib_cumulative': peak_rss(), 'details': details}
        writer.writerow(row)
        output.flush()
        rows.append(row)


def summarize(rows, path):
    with path.open('x', newline='', encoding='utf-8') as output:
        writer = csv.DictWriter(output, fieldnames=SUMMARY_FIELDS)
        writer.writeheader()
        for op in OPS:
            measured = [r for r in rows if r['operation'] == op and r['phase'] == 'sample']
            ok = [r for r in measured if r['status'] == 'success']
            wall = sorted(r['wall_ms'] for r in ok)
            cpu = [r['cpu_ms'] for r in ok]
            peaks = [r['process_peak_rss_kib_cumulative'] for r in measured if r['process_peak_rss_kib_cumulative'] is not None]
            count_warm = sum(r['operation'] == op and r['phase'] == 'warmup' and r['status'] != 'skipped' for r in rows)
            bad = sum(r['status'] == 'failure' for r in measured)
            skipped = sum(r['status'] == 'skipped' for r in measured)
            row = {'operation': op, 'planned_warmups': WARMUP, 'planned_samples': SAMPLES, 'actual_warmups': count_warm,
                   'actual_samples': len(ok) + bad, 'successes': len(ok), 'failures': bad, 'skipped': skipped,
                   'status': 'success' if len(ok) == SAMPLES and count_warm == WARMUP else ('incomplete' if measured else 'not_run'),
                   'process_peak_rss_kib_cumulative_max': max(peaks, default=None)}
            if wall:
                row.update(wall_mean_ms=statistics.mean(wall), wall_median_ms=statistics.median(wall),
                           wall_p95_nearest_rank_ms=wall[math.ceil(.95*len(wall))-1], wall_min_ms=wall[0],
                           wall_max_ms=wall[-1], cpu_mean_ms=statistics.mean(cpu), cpu_max_ms=max(cpu))
            writer.writerow(row)


def main(source, out):
    source = source.resolve()
    out = out.resolve()
    for directory in ('reports', 'results'):
        (out / directory).mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(source / 'src'))
    manifest = Path(__file__).with_name('ORIGINAL.sha256')
    rows = []
    info = {'status': 'failed', 'machine': platform.machine(), 'platform': sys.platform, 'scheme': 'adaptive_pop_dual',
            'warmups': WARMUP, 'samples': SAMPLES, 'proofs': {}, 'session_requests': [], 'errors': [], 'completed': {}}
    raw_path = out / 'results/pi_smoke_test_raw.csv'
    result = out / 'reports/functional_evidence.json'
    try:
        verify_inventory(source, manifest)
        from ssi_rac.access_control import DeviceSession, PDP, PEP
        from ssi_rac.anoncreds_system import AnonCredsSSIEnvironment, VC_TYPES
        from ssi_rac.core import canonical_json, verify_b64
        from ssi_rac.risk import RiskFeatures, RiskPolicy, RiskStateMachine
        from ssi_rac.variants import get_scheme

        config = json.loads((source / 'configs/paper.json').read_text(encoding='utf-8'))
        attrs = min(config['attributes_per_vc'])
        capacity = int(config['revocation_capacity'])
        weights = config['risk_trace_weights_bp']
        static = config['risk_static_features_bp']
        policy = RiskPolicy()
        machine = RiskStateMachine(policy, weights=weights)
        fixture = RiskFeatures(**static, failure_rate=1200, request_frequency=1600, behavior_drift=1000, network_risk=900)
        initial_risk = machine.smoothed_score_bp
        observation = machine.update(fixture)
        expected_raw = round(sum(weights[k] * v for k, v in fixture.to_dict().items()) / 10000)
        expected_smoothed = round(expected_raw * policy.eta)
        expected_ttl = round(5 + 55 * (1 - expected_smoothed / 10000) ** 2)
        ensure(initial_risk == 0 and sum(weights.values()) == 10000 and
               (policy.low_threshold_bp, policy.high_threshold_bp, policy.critical_threshold_bp) == (3000, 6000, 8000) and
               (policy.ttl_min_s, policy.ttl_max_s, policy.ttl_gamma, policy.eta) == (5, 60, 2.0, 0.6) and
               observation.raw_score_bp == expected_raw and observation.smoothed_score_bp == expected_smoothed and
               observation.risk_level == 'low' and policy.adaptive_ttl_s(expected_smoothed) == expected_ttl,
               'Original risk model or adaptive TTL check failed')
        info.update(config_sha256=sha(source/'configs/paper.json'), original_manifest_sha256=sha(manifest),
                    attrs_per_vc=attrs, registry_capacity=capacity,
                    risk={'fixture_kind': 'explicit normalized features for original scorer, no trace replay',
                          'input_bp': fixture.to_dict(), 'weights_bp': weights, 'alpha': policy.eta,
                          'thresholds_bp': [3000, 6000, 8000], 'raw_bp': expected_raw, 'smoothed_bp': expected_smoothed,
                          'ttl_s': expected_ttl, 'ttl_min_s': 5, 'ttl_max_s': 60, 'beta': 2})
        info['completed']['risk_and_ttl'] = True

        with tempfile.TemporaryDirectory(prefix='rbvp_pi_phase1_', dir=out) as native, raw_path.open('x', newline='', encoding='utf-8') as output:
            writer = csv.DictWriter(output, fieldnames=RAW_FIELDS)
            writer.writeheader()
            output.flush()
            start = time.perf_counter_ns()
            env = AnonCredsSSIEnvironment(attributes_per_vc=attrs, revocation_capacity=capacity,
                                         holder_count=1, work_dir=native)
            info['bootstrap_wall_ms'] = (time.perf_counter_ns() - start) / 1e6
            holder = env.devices[0]
            ensure(set(holder.credentials) == set(VC_TYPES) == {'ID', 'Cap', 'Sta'}, 'Three VC types not issued')
            ensure(isinstance(holder.link_secret, str) and bool(holder.link_secret), 'Link Secret missing')
            ensure(set(holder.revocation_states) == set(VC_TYPES), 'One or more witness states missing')
            info['completed'].update(three_vcs_issued=True, link_secret_generated=True, three_witness_states=True)
            scheme = get_scheme('adaptive_pop_dual')
            ensure(all((scheme.bind_proof_context, scheme.pop_bound, scheme.adaptive_ttl, scheme.vc_rac_link,
                        scheme.enforce_state_sequence, scheme.continuous_risk)), 'Adaptive security switches must stay enabled')
            pdp = PDP(scheme, risk_policy=policy)
            pep = PEP(pdp.public_key, scheme, risk_policy=policy)

            def context():
                return env.new_context(risk_score_bp=expected_smoothed, risk_level=observation.risk_level)

            def verify(token, ctx):
                valid, auth, reason = env.verify_rbvp(token, ctx, bind_proof_context=scheme.bind_proof_context)
                ensure(valid and auth is not None, 'RBVP rejected: ' + reason)
                return auth

            def issue(auth):
                decision, rac = pdp.issue_rac(auth)
                ensure(decision.effect == 'allow' and rac is not None, 'PDP/RAC rejected: ' + decision.reason)
                return decision, rac

            def request(device):
                return device.make_request('sensor/temperature', 'read', payload={'read': 'temperature'})

            def enforce(req):
                effect, reason = pep.verify_and_enforce(req, env.registry_versions)
                ensure(effect == 'permit', f'PEP rejected request: {effect}/{reason}')
                return effect, reason

            ctx = context()
            session = env.generate_rbvp(ctx, bind_proof_context=scheme.bind_proof_context)
            try:
                proof = session.rbvp.presentation.to_dict()
                proof_items = proof['proof']['proofs']
                ids = proof['identifiers']
                has_witness = [bool(x.get('non_revoc_proof')) for x in proof_items]
                ensure(len(proof_items) == len(ids) == 3 and all(has_witness) and
                       {x.get('rev_reg_id') for x in ids} == set(env.registry_versions) and
                       all(x.get('timestamp') == env.current_timestamp for x in ids),
                       'Presentation did not carry all three non-revocation subproofs')
                info['proofs'] = {'subproof_count': len(proof_items), 'non_revocation_subproofs': has_witness,
                                  'all_expected_registries_and_current_timestamp': True,
                                  'bind_proof_context': scheme.bind_proof_context}
                auth = verify(session.rbvp, ctx)
                info['completed'].update(rbvp_generated=True, rbvp_verified=True, non_revocation_verified=True,
                                         context_bound_positive_path=True, holder_ed25519_verified_by_verifier=True)
                decision, rac = issue(auth)
                ensure(decision.ttl_s == expected_ttl and rac.body['expires_at'] - rac.body['issued_at'] == expected_ttl,
                       'Issued RAC TTL differs from the original policy')
                ensure(verify_b64(pdp.public_key, rac.signature, canonical_json(rac.body)), 'PDP Ed25519 RAC check failed')
                info['completed'].update(pdp_decision=True, rac_issued=True, pdp_signature_verified=True)
                device = DeviceSession(session.ephemeral_private_key, rac, scheme)
                for index in range(1, 11):
                    req = request(device)
                    ensure(req.request['seq'] == index and bool(req.holder_signature), 'PoP signing/sequence missing')
                    effect, reason = enforce(req)
                    info['session_requests'].append({'sequence': index, 'effect': effect, 'reason': reason})
                info['completed'].update(rac_request_generated=True, pep_checks_passed=True, pop_verified_by_pep=True,
                                         ten_consecutive_accesses=True)
            finally:
                env.release_rbvp(session.rbvp)

            for phase, count in [('warmup', WARMUP), ('sample', SAMPLES)]:
                for iteration in range(1, count + 1):
                    current_ops = []
                    token = None

                    def run(op, func):
                        current_ops.append(op)
                        return measure(op, phase, iteration, func, rows, writer, output)

                    try:
                        ctx = context()
                        token = run(OPS[0], lambda: env.generate_rbvp(ctx, bind_proof_context=scheme.bind_proof_context))
                        auth = run(OPS[1], lambda: verify(token.rbvp, ctx))
                        _, rac = run(OPS[2], lambda: issue(auth))
                        dev = DeviceSession(token.ephemeral_private_key, rac, scheme)
                        req = run(OPS[3], lambda: request(dev))
                        run(OPS[4], lambda: enforce(req))
                    except Exception as exc:
                        details = failure(exc)
                        info['errors'].append({'phase': phase, 'iteration': iteration, 'reason': details})
                        for op in OPS[len(current_ops):]:
                            row = {'phase': phase, 'iteration': iteration, 'operation': op, 'status': 'skipped', 'details': details}
                            rows.append(row)
                            writer.writerow(row)
                        output.flush()
                    finally:
                        if token is not None:
                            env.release_rbvp(token.rbvp)
        info['status'] = 'passed' if len(rows) == len(OPS)*(SAMPLES+WARMUP) and not info['errors'] else 'failed'
    except Exception as exc:
        info['errors'].append({'phase': 'functional_or_setup', 'reason': failure(exc)})
    finally:
        info['process_peak_rss_kib'] = peak_rss()
        if not raw_path.exists():
            with raw_path.open('x', newline='', encoding='utf-8') as output:
                csv.DictWriter(output, fieldnames=RAW_FIELDS).writeheader()
        summarize(rows, out / 'results/pi_smoke_test_summary.csv')
        emit_json(result, info)
    print(json.dumps({'status': info['status'], 'errors': info['errors'], 'output': str(out)}, ensure_ascii=False))
    return 0 if info['status'] == 'passed' else 2


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    sys.exit(main(args.source, args.out))
