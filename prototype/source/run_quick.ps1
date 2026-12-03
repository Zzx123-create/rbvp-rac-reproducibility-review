param(
    [string]$Python = "python",
    [string]$Output = "results_quick_local"
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

Write-Host "[1/4] Checking Python and project version"
& $Python --version
& $Python -c "import anoncreds, ssi_rac; print('ssi_rac', ssi_rac.__version__)"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[2/4] Running automated tests"
& $Python -m pytest -q
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[3/4] Running all quick suites"
& $Python run_experiment.py --config configs/quick.json --output $Output
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[4/4] Summarizing and drawing figures"
& $Python analyze_results.py --input "$Output/raw_metrics.csv" --output $Output
exit $LASTEXITCODE
