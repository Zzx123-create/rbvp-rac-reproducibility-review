"""Read-only hardware and virtual-environment inventory for RBVP-RAC phase 1."""

import argparse
import datetime
import importlib.metadata as metadata
import json
import os
import platform
import shutil
import ssl
import struct
import subprocess
import sys
from pathlib import Path


def read(path):
    try:
        return Path(path).read_text(encoding='utf-8', errors='replace').replace('\x00', '').strip()
    except OSError:
        return None


def command(*args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, errors='replace', timeout=10)
        return {'exit_code': p.returncode, 'stdout': p.stdout.strip(), 'stderr': p.stderr.strip()}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'exit_code': None, 'error': str(exc)}


def package_versions():
    versions = {}
    for name in ('anoncreds', 'cryptography', 'cffi', 'pycparser', 'numpy', 'pandas',
                 'scikit-learn', 'scipy', 'matplotlib', 'psutil', 'pytest', 'pip'):
        try:
            versions[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            versions[name] = None
    return versions


def collect(workdir):
    disk = shutil.disk_usage(workdir)
    clocks = {}
    for cpu in sorted(Path('/sys/devices/system/cpu').glob('cpu[0-9]*')):
        path = cpu / 'cpufreq'
        clocks[cpu.name] = {k: read(path / k) for k in ('scaling_cur_freq', 'scaling_min_freq',
                                                      'scaling_max_freq', 'cpuinfo_max_freq', 'scaling_governor')}
    status = command('vcgencmd', 'get_throttled')
    flags = None
    if status.get('exit_code') == 0:
        try:
            bits = int(status['stdout'].split('=')[-1], 0)
            names = {0: 'under_voltage_now', 1: 'arm_frequency_capped_now', 2: 'throttled_now',
                     3: 'soft_temperature_limit_now', 16: 'under_voltage_occurred_since_boot',
                     17: 'arm_frequency_cap_occurred_since_boot', 18: 'throttling_occurred_since_boot',
                     19: 'soft_temperature_limit_occurred_since_boot'}
            flags = {value: bool(bits & (1 << bit)) for bit, value in names.items()}
        except (ValueError, KeyError):
            pass
    memory = {line.split(':', 1)[0]: line.split(':', 1)[1].strip()
              for line in (read('/proc/meminfo') or '').splitlines() if ':' in line}
    imports = {}
    for module in ('anoncreds', 'cryptography'):
        try:
            __import__(module)
            imports[module] = {'ok': True}
        except Exception as exc:
            imports[module] = {'ok': False, 'error': f'{type(exc).__name__}: {exc}'}
    return {
        'status': 'observed', 'observed_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'host': platform.node(), 'board_model': read('/proc/device-tree/model'), 'os_release': read('/etc/os-release'),
        'kernel': platform.release(), 'machine': platform.machine(), 'pointer_bits': struct.calcsize('P') * 8,
        'libc': platform.libc_ver(), 'python': sys.version, 'python_executable': sys.executable,
        'virtual_environment': sys.prefix, 'python_base_prefix': sys.base_prefix, 'openssl': ssl.OPENSSL_VERSION,
        'cpu_count': os.cpu_count(), 'lscpu': command('lscpu'), 'cpu_frequency_khz': clocks,
        'vcgencmd_temperature': command('vcgencmd', 'measure_temp'), 'vcgencmd_arm_clock': command('vcgencmd', 'measure_clock', 'arm'),
        'thermal_milli_celsius': {p.parent.name: {'type': read(p.parent / 'type'), 'value': read(p)}
                                  for p in sorted(Path('/sys/class/thermal').glob('thermal_zone*/temp'))},
        'throttling': status, 'throttling_flags': flags, 'memory': {k: memory.get(k) for k in ('MemTotal','MemAvailable','SwapTotal','SwapFree')},
        'disk_bytes': {'path': str(workdir), 'total': disk.total, 'used': disk.used, 'free': disk.free},
        'packages': package_versions(), 'imports': imports, 'pip_check': command(sys.executable, '-m', 'pip', 'check'),
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workdir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    opts = parser.parse_args()
    opts.output.parent.mkdir(parents=True, exist_ok=True)
    with opts.output.open('x', encoding='utf-8') as out:
        json.dump(collect(opts.workdir), out, ensure_ascii=False, indent=2)
        out.write('\n')
