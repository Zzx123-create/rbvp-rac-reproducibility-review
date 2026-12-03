[CmdletBinding()]
param(
    [Parameter(Mandatory=$true,Position=0)][ValidateSet('Provision','Registry','Gateway')][string]$Action,
    [Parameter(Mandatory=$true)][string]$Phase1Root,
    [Parameter(Mandatory=$true)][string]$PrivateLab,
    [Parameter(Mandatory=$true)][string]$GatewayIp,
    [string]$PythonPath='python.exe'
)
$ErrorActionPreference='Stop'
$base=(Resolve-Path -LiteralPath $Phase1Root).Path
$lab=[System.IO.Path]::GetFullPath($PrivateLab)
$ip=[System.Net.IPAddress]::Parse($GatewayIp)
if($ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork){throw 'GatewayIp must be IPv4.'}
$env:PYTHONDONTWRITEBYTECODE='1'
$cli=Join-Path $PSScriptRoot 'phase3.py'
$argsForRun=@($cli,'--base',$base,$Action.ToLowerInvariant(),'--lab',$lab)
switch($Action){
    'Provision' {$argsForRun+=@('--host',$GatewayIp)}
    'Registry' {$argsForRun+=@('--listen','127.0.0.1:19444')}
    'Gateway' {$argsForRun+=@('--listen',"${GatewayIp}:19443",'--registry','127.0.0.1:19444')}
}
& $PythonPath @argsForRun
exit $LASTEXITCODE
