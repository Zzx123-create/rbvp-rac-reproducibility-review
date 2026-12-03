"""Run independently staged, real mTLS experiments with the original V4.1.0."""

import argparse
import hashlib
import sys
from pathlib import Path

PINNED_MANIFEST='b0f679ab73691eb062ded5bee65af4a0456da479fdd129452f8fbdfd1814e22a'
PINNED_PAPER='8c194589bf2c786a9028d54e27ef0b208320ab3453a256d4434cc4942e172147'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source(base):
    base=base.resolve()
    mf=base/'ORIGINAL.sha256'
    root=base/'source'
    if sha(mf)!=PINNED_MANIFEST or sha(root/'configs/paper.json')!=PINNED_PAPER:
        raise RuntimeError('Unexpected original manifest or paper config')
    mapped={}
    for line in mf.read_text(encoding='utf-8').splitlines():
        expected,path=line.split('  ',1)
        if sha(root/path)!=expected:
            raise RuntimeError('Original file changed: '+path)
        mapped[path]=expected
    paths={p.relative_to(root).as_posix() for p in (root/'src').rglob('*.py')}
    if paths!={p for p in mapped if p.startswith('src/') and p.endswith('.py')}:
        raise RuntimeError('Extra/missing source files')
    sys.path.insert(0,str(root/'src'))
    return root


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base',required=True,type=Path,help='Verified phase-one directory containing ORIGINAL.sha256 and source/')
    sub=p.add_subparsers(dest='command',required=True)
    q=sub.add_parser('provision');q.add_argument('--lab',required=True,type=Path);q.add_argument('--host',required=True)
    q=sub.add_parser('gateway');q.add_argument('--listen',required=True);q.add_argument('--lab',required=True,type=Path)
    q.add_argument('--registry',default='127.0.0.1:19444');q.add_argument('--enable-lab-events',action='store_true')
    q=sub.add_parser('registry');q.add_argument('--listen',default='127.0.0.1:19444');q.add_argument('--lab',required=True,type=Path)
    q.add_argument('--enable-lab-events',action='store_true')
    q=sub.add_parser('run');q.add_argument('--config',required=True,type=Path);q.add_argument('--output',required=True,type=Path)
    q.add_argument('--mode',choices=('pilot','formal'),default='pilot')
    a=p.parse_args()
    root=source(a.base)
    from phase3_net.transport import provision_certificates,read_json,serve,tls_context
    if a.command=='provision':
        from phase3_net.credentials import provision
        config=read_json(root/'configs/paper.json')
        a.lab.mkdir(parents=True,exist_ok=False)
        provision_certificates(a.lab/'tls',[a.host])
        provision(a.lab/'fixture',min(config['attributes_per_vc']),2,0,int(config['revocation_capacity']))
        return
    if a.command=='run':
        from phase3_net.bench import run
        cfg=read_json(a.config)
        if cfg['original_manifest_sha256']!=PINNED_MANIFEST:
            raise RuntimeError('Unexpected source binding in run configuration')
        run(a.config,a.output,a.mode)
        return
    from phase3_net.services import Registry,Gateway
    tls=a.lab/'tls'
    if a.command=='registry':
        registry=Registry(a.lab/'fixture/registry',a.enable_lab_events)
        serve(a.listen,tls_context(tls,'registry',server=True),registry.dispatch)
    else:
        w=Gateway(a.lab/'fixture/public',a.registry,tls_context(tls,'gateway'),.5,3.0,a.enable_lab_events)
        serve(a.listen,tls_context(tls,'gateway',server=True),w.dispatch)


if __name__=='__main__':
    main()
