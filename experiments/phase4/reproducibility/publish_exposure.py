"""Publish P4 data and code after a finished run, verifying the result inventory."""
import csv
import hashlib
import json
import shutil
import sys
import zipfile
from collections import Counter
from pathlib import Path

from analyze_exposure import main as analyze
from report_exposure import make_report

HERE = Path(__file__).resolve().parent
MODULES = ('phase4.py','exposure_holder.py','exposure_services.py','run_exposure.py',
           'analyze_exposure.py','report_exposure.py','publish_exposure.py')
DOCS = ('公式30与源码对应关系核查.md','实验复现说明.md')
SCENARIO_N = {'A1':30,'A2-100':30,'A2-500':30,'A2-1000':30,'A3':6,
              'B1':30,'B2-100':30,'B2-500':30,'B2-1000':30,'B3':30}


def read(path):
    with path.open(encoding='utf-8-sig',newline='') as stream:
        return list(csv.DictReader(stream))


def publish(raw, scratch, dest):
    if not (raw/'complete.json').is_file():
        raise RuntimeError('P4 formal run has no completion marker')
    scratch.mkdir(parents=True,exist_ok=False)
    sys.argv = [sys.argv[0],str(raw),str(scratch)]
    analyze()
    if not make_report(scratch,raw):
        raise RuntimeError('Formal sample counts differ from the scheduled design')
    for n in DOCS:
        shutil.copy2(dest/n,scratch/n)
    code = scratch/'reproducibility'
    code.mkdir()
    for n in MODULES:
        shutil.copy2(HERE/n,code/n)

    log = scratch/'exposure_execution.log'
    concise = []
    for n in ('stdout','stderr'):
        old = raw.with_name(raw.name+f'_{n}.log')
        if old.exists():
            concise.append(f'\n----- Windows coordinator {n} -----\n'+old.read_text(encoding='utf-8',errors='replace'))
    with log.open('a',encoding='utf-8') as f:
        f.writelines(concise)
    for n in ('preflight.json','pilot_measurement_gate.json'):
        if (raw/n).is_file():
            shutil.copy2(raw/n,scratch/n)
    trials = read(scratch/'exposure_trial_summary.csv')
    formal = [r for r in trials if r['phase']=='formal']
    pilot = [r for r in trials if r['phase']=='pilot']
    assert len(pilot)==30 and Counter(r['scenario'] for r in formal)==SCENARIO_N
    requests = read(scratch/'exposure_requests_raw.csv')
    bounds = read(scratch/'exposure_bound_validation.csv')
    assert len({(r['trial_id'],r['request_seq']) for r in requests})==len(requests)
    assert {r['trial_id'] for r in bounds}=={r['trial_id'] for r in trials}
    assert all((scratch/f'exposure_{group}.{ext}').stat().st_size > 1000
               for group in ('finite_delivery','unavailable_delivery') for ext in ('pdf','svg'))
    hashes = {}
    for path in scratch.rglob('*'):
        if path.is_file():
            hashes[path.relative_to(scratch).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    (scratch/'SHA256SUMS').write_text(''.join(f'{digest}  {name}\n' for name,digest in sorted(hashes.items())),
                                     encoding='utf-8')
    shutil.copytree(scratch, dest, dirs_exist_ok=True)
    for name,digest in hashes.items():
        assert hashlib.sha256((dest/name).read_bytes()).hexdigest()==digest,name
    archive = dest.parent/'RBVP_RAC_Phase4_Exposure_Results.zip'
    temporary_archive = scratch.with_suffix('.zip')
    with zipfile.ZipFile(temporary_archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for n in sorted([*hashes,'SHA256SUMS']):
            z.write(dest/n,'phase4/'+n)
    with zipfile.ZipFile(temporary_archive) as z:
        assert z.testzip() is None
        assert not any(n.endswith(('.pem','.key','.tar.gz')) or '/holders/' in n for n in z.namelist())
    temporary_archive.replace(archive)
    print(json.dumps({'formal':len(formal),'pilot':len(pilot),'requests':len(requests),
                      'checks':len(hashes),'archive':str(archive)},ensure_ascii=False))


if __name__=='__main__':
    if len(sys.argv)!=4:
        raise SystemExit('usage: publish_exposure.py RUN_DIRECTORY SCRATCH_DIRECTORY OUTPUT_PHASE4_DIRECTORY')
    publish(*map(Path,sys.argv[1:]))
