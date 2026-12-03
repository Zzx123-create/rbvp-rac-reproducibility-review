"""Validate, package and hash P5 outputs. Session keys and private lab are excluded."""
import argparse
import csv
import hashlib
import json
import shutil
import subprocess
import sys
import zipfile
from collections import Counter
from pathlib import Path

HERE=Path(__file__).resolve().parent
FILES=('phase5.py','reauth_holder.py','run_phase5.py','analyze_phase5.py','report_phase5.py','publish_phase5.py')


def table(path):
    with path.open(encoding='utf-8-sig',newline='') as stream:
        return list(csv.DictReader(stream))


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('run',type=Path)
    parser.add_argument('scratch',type=Path)
    parser.add_argument('dest',type=Path)
    parser.add_argument('--prior',type=Path)
    a=parser.parse_args()
    if not (a.run/'complete.json').exists():
        raise RuntimeError('No P5 completion marker')
    a.scratch.mkdir(parents=True,exist_ok=False)
    analysis=[sys.executable,str(HERE/'analyze_phase5.py'),str(a.run),str(a.scratch)]
    if a.prior:
        analysis+=['--prior',str(a.prior)]
    subprocess.run(analysis,check=True)
    subprocess.run([sys.executable,str(HERE/'report_phase5.py'),str(a.scratch)],check=True)
    rows=table(a.scratch/'reauth_run_summary.csv')
    official=[r for r in rows if r['stage']=='formal']
    pilot=[r for r in rows if r['stage']=='pilot']
    assert len(pilot)==5
    count=Counter((r['suite'],r['n'],r['hz'],r['backoff_ms']) for r in official)
    expected={('single',str(n),'0','0'):3 for n in (10,50,100)}
    expected.update({('frequency','10',str(hz),str(delay)):3 for hz,delay in ((0,0),(1,0),(6,0),(6,750))})
    assert count==expected,(count,expected)
    assert all(r['missing_scheduled_rows']=='0' for r in official)
    demand=[r for r in table(a.scratch/'reauth_access_raw.csv') if r['phase']=='frequency']
    assert len({(r['run_id'],r['holder'],r['slot']) for r in demand})==len(demand)
    accepted=set(r['run_id'] for r in official)
    assert sum(r['run_id'] in accepted for r in demand)==16800
    ev=[r for r in table(a.scratch/'reauth_event_summary.csv') if r['stage']=='formal']
    assert len(ev)==96
    for r in ev:
        old=json.loads(r['registry_version_before'])
        new=json.loads(r['registry_version_after'])
        assert old.keys()==new.keys() and all(new[k]-old[k]==int(':sta:' in k) for k in old),r['event_id']
    publications=[r for r in table(a.scratch/'reauth_events_raw.csv') if
                  r['run_id'] in accepted and r['kind']=='registry_published']
    assert len(publications)==96
    assert all(r['before_bit']=='0' and r['after_bit']=='1' for r in publications)
    assert len({(r['run_id'],r['sta_revocation_index']) for r in publications})==96
    for chart in ('scale','frequency','mitigation'):
        for ext in ('pdf','svg'):
            assert (a.scratch/f'reauth_{chart}.{ext}').stat().st_size>1000
    shutil.copy2(a.dest/'实验复现说明.md',a.scratch/'实验复现说明.md')
    code=a.scratch/'reproducibility'
    code.mkdir()
    sources={}
    for n in FILES:
        path=code/n
        shutil.copy2(HERE/n,path)
        sources['reproducibility/'+n]=hashlib.sha256(path.read_bytes()).hexdigest()
    (a.scratch/'新增源码_SHA256.txt').write_text(''.join(f'{sha}  {name}\n' for name,sha in sorted(sources.items())),
                                               encoding='utf-8')
    manifest={p.relative_to(a.scratch).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
              for p in a.scratch.rglob('*') if p.is_file()}
    (a.scratch/'SHA256SUMS').write_text(''.join(f'{sha}  {name}\n' for name,sha in sorted(manifest.items())),
                                     encoding='utf-8')
    shutil.copytree(a.scratch,a.dest,dirs_exist_ok=True)
    interim=a.scratch.with_suffix('.zip')
    with zipfile.ZipFile(interim,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as zipf:
        for n in sorted([*manifest,'SHA256SUMS']):
            zipf.write(a.dest/n,'phase5/'+n)
    with zipfile.ZipFile(interim) as z:
        assert z.testzip() is None
        for n,sha in manifest.items():
            assert hashlib.sha256(z.read('phase5/'+n)).hexdigest()==sha
            assert hashlib.sha256((a.dest/n).read_bytes()).hexdigest()==sha
        assert not any(n.endswith(('.key','.pem','.tar.gz')) or '/holders/' in n for n in z.namelist())
    result=a.dest.parent/'RBVP_RAC_Phase5_Reauthentication_Results.zip'
    interim.replace(result)
    print(json.dumps({'formal_runs':len(official),'formal_events':len(ev),'verified_files':len(manifest),
                      'archive':str(result)},ensure_ascii=False))


if __name__=='__main__':
    main()
