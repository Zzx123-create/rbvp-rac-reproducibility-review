"""Offline issuer fixtures; holder-only and verifier-only views of the protocol."""

import json
import shutil
import tempfile
from pathlib import Path
from types import SimpleNamespace

from anoncreds import (Credential, CredentialDefinition, CredentialRevocationState,
                       RevocationRegistryDefinition, RevocationStatusList, Schema)

from ssi_rac.anoncreds_system import AnonCredsSSIEnvironment, RevocationStateReceiver, SignedRevocationState, VC_TYPES
from ssi_rac.core import ChallengeStore, canonical_json, load_public_key, public_key_b64, sign_b64, verify_b64

from .transport import json_bytes, read_json, write_private


def provision(directory, attributes, holders, events, capacity):
    if not 0 <= events < holders < capacity:
        raise ValueError('Require 0 <= events < holders < capacity')
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    (directory / 'public').mkdir()
    (directory / 'registry').mkdir()
    (directory / 'holders').mkdir()
    with tempfile.TemporaryDirectory(dir=directory) as temporary:
        env = AnonCredsSSIEnvironment(attributes, capacity, holders, work_dir=temporary)
        public = {'issuer_id': env.issuer_id, 'attributes_per_vc': attributes, 'capacity': capacity,
                  'rm_key': public_key_b64(env.revocation_manager_public_key), 'artifacts': {}}
        for kind, art in env.artifacts.items():
            shutil.copyfile(art.tails_path, directory / 'public' / f'{kind}.tails')
            public['artifacts'][kind] = {name: getattr(art, name) for name in ('schema_id', 'cred_def_id', 'rev_reg_id')}
            for field in ('schema', 'cred_def', 'rev_reg_def'):
                public['artifacts'][kind][field] = getattr(art, field).to_json()
        write_private(directory / 'public' / 'protocol.json', json_bytes(public))
        for index, device in enumerate(env.devices):
            data = {'device_id': device.device_id, 'link_secret': device.link_secret, 'indices': device.revocation_indices,
                    'states': {k: v.to_json() for k, v in device.revocation_states.items()},
                    'credentials': {k: v.to_json() for k, v in device.credentials.items()}}
            write_private(directory / 'holders' / f'{index}.json', json_bytes(data))
        for event in range(events + 1):
            revoked_index = event - 1
            if event:
                timings = env.hard_revoke('Sta', target_device_index=revoked_index).to_dict()
                signed = env.latest_signed_revocation_state()
            else:
                timings = {}
                payload = env._revocation_state_payload('Sta', env.current_timestamp)
                signed = SignedRevocationState(payload, sign_b64(env.revocation_manager_private_key, canonical_json(payload)))
            snapshot = {'event': event, 'payload': signed.payload, 'signature': signed.signature,
                        'lists': {art.rev_reg_id: art.status_list.to_json() for art in env.artifacts.values()}}
            write_private(directory / 'registry' / f'{event}.json', json_bytes(snapshot))
            if not event:
                write_private(directory / 'public' / 'initial.json', json_bytes(snapshot))
            else:
                record = {'event': event, 'target_holder': revoked_index, 'offline_issuer_ms': timings}
                write_private(directory / 'registry' / f'event-{event}.json', json_bytes(record))


def load_protocol(directory, holder_file=None):
    directory = Path(directory)
    data = read_json(directory / 'protocol.json')
    # The original methods use these explicitly populated public fields. Issuer
    # keys, issuer functions and any other holders' material are never exported.
    env = AnonCredsSSIEnvironment.__new__(AnonCredsSSIEnvironment)
    env.issuer_id = data['issuer_id']
    env.attributes_per_vc = data['attributes_per_vc']
    env.revocation_capacity = data['capacity']
    env.challenge_store = ChallengeStore(ttl_s=120)
    env.revocation_manager_public_key = load_public_key(data['rm_key'])
    env.artifacts = {}
    env.devices = []
    for kind in VC_TYPES:
        public = data['artifacts'][kind]
        env.artifacts[kind] = SimpleNamespace(schema_id=public['schema_id'], cred_def_id=public['cred_def_id'],
                                             rev_reg_id=public['rev_reg_id'], schema=Schema.load(public['schema']),
                                             cred_def=CredentialDefinition.load(public['cred_def']),
                                             rev_reg_def=RevocationRegistryDefinition.load(public['rev_reg_def']),
                                             tails_path=str(directory / f'{kind}.tails'))
    feed = RegistryFeed(env)
    feed.apply(read_json(directory / 'initial.json'))
    if holder_file:
        holder = read_json(holder_file)
        env.devices = [SimpleNamespace(device_id=holder['device_id'], link_secret=holder['link_secret'],
                                       credentials={k: Credential.load(x) for k, x in holder['credentials'].items()},
                                       revocation_indices=holder['indices'],
                                       revocation_states={k: CredentialRevocationState.load(x)
                                                          for k, x in holder['states'].items()})]
    return env, feed


class RegistryFeed:
    def __init__(self, env):
        self.env = env
        self.receiver = RevocationStateReceiver(env.revocation_manager_public_key,
                                                {x.rev_reg_id for x in env.artifacts.values()})
        self.event = -1
        self.previous = None

    def apply(self, wire):
        event = int(wire['event'])
        if event == self.event and wire == self.previous:
            return False
        if event <= self.event:
            raise ValueError('Registry payload changed without event progress')
        state = SignedRevocationState(wire['payload'], wire['signature'])
        # Verify signature and digests before native decoding and witness work.
        check = RevocationStateReceiver(self.env.revocation_manager_public_key,
                                       self.receiver.expected_registry_ids)
        valid, reason = check.accept(state, wire['lists'])
        if not valid:
            raise ValueError(f'Registry snapshot: {reason}')
        if self.event >= 0:
            if check.latest_timestamp <= self.receiver.latest_timestamp or any(
                v < self.receiver.latest_versions[k] for k, v in check.latest_versions.items()
            ) or check.latest_versions == self.receiver.latest_versions:
                raise ValueError('Registry version/timestamp did not advance monotonically')
        lists = {rid: RevocationStatusList.load(text) for rid, text in wire['lists'].items()}
        witnesses = []
        for device in self.env.devices:
            witnesses.append({kind: CredentialRevocationState.create(
                art.rev_reg_def, lists[art.rev_reg_id], device.revocation_indices[kind], art.tails_path,
                device.revocation_states[kind], art.status_list,
            ) for kind, art in self.env.artifacts.items()})
        self.receiver = check
        for art in self.env.artifacts.values():
            art.status_list = lists[art.rev_reg_id]
            art.status_version = check.latest_versions[art.rev_reg_id]
        for device, updated in zip(self.env.devices, witnesses):
            device.revocation_states = updated
        self.env.current_timestamp = check.latest_timestamp
        self.previous, self.event = wire, event
        return True
