#Requires -Version 7.4
# Synthetic Graph module. No credentials or network access required.
$ErrorActionPreference='Stop'
$root=[IO.Directory]::CreateTempSubdirectory('M365-Test-').FullName
$modulePath=$env:PSModulePath
$env:PSModulePath=$root
$module=New-Item -ItemType Directory -Path (Join-Path $root 'Microsoft.Graph.Authentication')
$script=Join-Path $root 'M365-SecurityCheck.ps1'
Copy-Item (Join-Path $PSScriptRoot '../M365-SecurityCheck.ps1') $root
Copy-Item (Join-Path $PSScriptRoot '../Bowes.template.html') $root
@'
function Connect-MgGraph {}
function Disconnect-MgGraph {}
function Get-MgContext {Get-Content -Raw (Join-Path $PSScriptRoot '../context.json') | ConvertFrom-Json}
function Invoke-MgGraphRequest {
 param($Uri)
 if($Uri -like '*/organization?*'){return @{value=@(@{id=(Get-MgContext).TenantId;displayName='Exemple 東京'})}}
 if($Uri -match '/queries$'){return @{id='test';status='succeeded'}}
 if($Uri -match 'interactiveUser' -and $Uri -notmatch 'nonInteractiveUser|%20lt%20'){
  return @{value=@([pscustomobject]@{id='demo';userPrincipalName='employee@example.org';createdDateTime='2026-05-01T10:00:00Z';ipAddress='192.0.2.1';status=@{errorCode=0}})}
 }
 return @{value=@()}
}
'@ | Set-Content (Join-Path $module.FullName 'Microsoft.Graph.Authentication.psm1')
$a=[guid]::NewGuid().ToString()
$b=[guid]::NewGuid().ToString()
@{tenant=$a;admin='old@example.org';original=@('192.0.2.1')} | ConvertTo-Json | Set-Content (Join-Path $root 'monitor.local.json')
function Invoke-ClientTest($id,$login,$run,$expected,$pin){
 @{TenantId=$id;Account=$login} | ConvertTo-Json | Set-Content (Join-Path $root 'context.json')
 $out=Join-Path $root $run
 $options=@()
 if($pin){$options+=@('-TenantId',$pin)}
 & (Join-Path $PSHOME ($IsWindows ? 'pwsh.exe' : 'pwsh')) -NoProfile -File $script -OutputFolder $out -ReportFolder (Join-Path $root reports) -OfflineGeo -OfflineAsn -EndUtc 2026-05-01T11:00:00Z @options
 if($pin -and $pin -ne $id){
  if(!$LASTEXITCODE -or (Test-Path (Join-Path $out 'Identity.json'))){throw 'Unexpected tenant accepted'}
  return
 }
 if($LASTEXITCODE){throw "Run failed: $run"}
 $summary=Get-Content -Raw (Join-Path $out 'Summary.json') | ConvertFrom-Json
 if($summary.Tenant -ne $id -or $summary.High -ne $expected){throw "Unexpected tenant or priority: $run"}
}
try {
 Invoke-ClientTest $a 'one@example.org' first 1 $null
 Invoke-ClientTest $b 'two@example.org' second 0 $null
 Invoke-ClientTest $a 'other@example.org' third 1 $a
 Invoke-ClientTest $b 'two@example.org' mismatch 0 $a 2>$null
 $files=@(Get-ChildItem (Join-Path $root reports) -Filter '*-Report.html')
 if($files.Count -ne 2){throw 'Reports collided'}
 foreach($id in $a,$b){
  if(@($files | Select-String -SimpleMatch "content=`"$id`"").Count -ne 1){throw "Missing report for $id"}
 }
 Write-Host 'PASS: tenant isolation, legacy settings, account changes, duplicate display names and tenant mismatch rejection.'
}finally{
 $env:PSModulePath=$modulePath
}
