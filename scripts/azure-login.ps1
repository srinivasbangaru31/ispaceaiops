[CmdletBinding()]
param([switch]$UseDeviceCode)

$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$AzCli = Get-Command az -ErrorAction SilentlyContinue
if (-not $AzCli) {
    throw 'Azure CLI was not found. Install Azure CLI, reopen PowerShell, and run this script again.'
}

$env:AZURE_CONFIG_DIR = Join-Path $ProjectRoot '.local\azure-cli'
New-Item -ItemType Directory -Path $env:AZURE_CONFIG_DIR -Force | Out-Null
$env:AZURE_LOGGING_ENABLE_LOG_FILE = 'false'

Write-Host 'Signing in to the project-local Azure CLI profile. Your existing Azure CLI profile will not be changed.' -ForegroundColor Cyan
$LoginArguments = @('login')
if ($UseDeviceCode) {
    Write-Warning 'Device-code sign-in may be blocked by your tenant Conditional Access policy for Microsoft Graph.'
    $LoginArguments += '--use-device-code'
}
& $AzCli.Source @LoginArguments
if ($LASTEXITCODE -ne 0) { throw 'Azure sign-in did not complete.' }

Write-Host "Signed-in subscriptions in this app profile:" -ForegroundColor Green
& $AzCli.Source account list --all --query "[].{Name:name,State:state,Default:isDefault}" --output table
if ($LASTEXITCODE -ne 0) { throw 'Could not verify subscriptions in the project-local Azure profile.' }
