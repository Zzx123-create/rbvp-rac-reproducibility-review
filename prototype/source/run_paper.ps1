param(
    [string]$Python = "python",
    [string]$Output = "results_paper_v4_1"
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

Write-Host "[1/4] Checking Python and project version"
& $Python --version
& $Python -c "import anoncreds, ssi_rac; print('ssi_rac', ssi_rac.__version__)"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[2/4] Running automated tests before formal measurement"
& $Python -m pytest -q
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[3/4] Running formal paper configuration; this may take hours"
& $Python run_experiment.py --config configs/paper.json --output $Output
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[4/4] Summarizing, testing, and drawing formal figures"
& $Python analyze_results.py --input "$Output/raw_metrics.csv" --output $Output
exit $LASTEXITCODE
