#!/usr/bin/env bash
set -euo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

existing=${1:-/home/lab/RBVP_RAC/.venv/bin/python}
mkdir -p reports results
[[ ! -e reports/pi_environment.json && ! -e results/pi_smoke_test_raw.csv ]] || {
    printf 'Use a fresh phase-1 directory to preserve previous output.\n' >&2
    exit 1
}
audit_python=$existing
if [[ ! -x "$audit_python" ]]; then audit_python=$(command -v python3); fi
"$audit_python" phase1_environment.py --workdir "$PWD" --output reports/pi_environment_before.json

compatible() {
    "$1" -c 'import importlib.metadata as m, platform, struct, sys; import anoncreds, cryptography; assert sys.version_info[:2] in ((3,11),(3,12)); assert platform.machine()=="aarch64" and struct.calcsize("P")==8; assert m.version("anoncreds")=="0.2.3" and m.version("cryptography")=="46.0.3"'
}

if [[ -x "$existing" ]] && compatible "$existing"; then
    py=$existing
    printf '%s\n' 'existing_dedicated_venv_reused_without_install' > reports/venv_strategy.txt
else
    py="$PWD/.venv/bin/python"
    printf '%s\n' 'isolated_phase1_venv_created_from_system_python' > reports/venv_strategy.txt
    python3 -c 'import platform,struct,sys; assert sys.version_info[:2] in ((3,11),(3,12)); assert platform.machine()=="aarch64" and struct.calcsize("P")==8'
    python3 -m venv .venv
    "$py" -m pip install --only-binary=:all: -r requirements-phase1.txt | tee reports/dependency_install.log
    compatible "$py"
fi
"$py" phase1_environment.py --workdir "$PWD" --output reports/pi_environment.json
status=0
"$py" pi_phase1.py --source source --out . || status=$?
"$py" phase1_environment.py --workdir "$PWD" --output reports/pi_environment_after.json
exit "$status"
