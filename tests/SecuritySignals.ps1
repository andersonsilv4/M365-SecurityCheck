#Requires -Version 7.4
# End-to-end offline fixtures for the daily review and escalation paths.
$ErrorActionPreference='Stop'
$root=[IO.Directory]::CreateTempSubdirectory('SecuritySignals-').FullName
$originalPath=$env:PSModulePath
$module=New-Item -ItemType Directory -Path (Join-Path $root 'Microsoft.Graph.Authentication')
Copy-Item "$PSScriptRoot/../M365-SecurityCheck.ps1","$PSScriptRoot/../Bowes.template.html" $root
@'
function Connect-MgGraph {}
function Disconnect-MgGraph {}
function Get-MgContext { @{TenantId='11111111-2222-3333-4444-555555555555';Account='admin@example.org'} }
function Invoke-MgGraphRequest {
 param($Uri)
 $scenario=Get-Content "$PSScriptRoot/../case.txt"
 $rows=@()
 if($Uri -match '/organization'){return @{value=@(@{id=(Get-MgContext).TenantId;displayName='Example Company'})}}
 if($Uri -match '/queries$'){return @{id='test';status='succeeded'}}
 if($Uri -match '/records' -and $scenario -eq 'risk'){
  $rows=@(foreach($op in 'Send','New-InboxRule'){
   @{id=$op;operation=$op;createdDateTime='2026-05-01T10:15:00Z';userPrincipalName='lee@example.org'
     auditData=@{ResultStatus='Succeeded';AppAccessContext=@{AADSessionId='session1'}}}
  })
 }
 if($Uri -match 'nonInteractiveUser'){
  $rows=@(foreach($i in 1..6){
   [pscustomobject]@{id="bg$i";createdDateTime="2026-05-01T10:0${i}:00Z";userPrincipalName='lee@example.org'
    status=@{errorCode=($i -eq 1 ? 50173 : 0)}
    sessionId='session1';appDisplayName='Graph Files Manager';deviceDetail=@{deviceId=$(if($scenario -eq 'reuse' -and $i -eq 6){'other'}else{'known'})}
    location=@{countryOrRegion=$(if($scenario -eq 'reuse' -and $i -eq 6){'GB'}else{'CA'});city=($i -eq 2 ? 'City A' : 'City B')}
    ipAddress=($i -eq 2 ? '192.0.2.1' : '2001:db8::1')
    riskLevelDuringSignIn=$(if($scenario -eq 'risk' -and $i -eq 6){'high'}else{'none'})}
  })
 }elseif($Uri -match '%20lt%20'){
  $rows=@([pscustomobject]@{userPrincipalName='lee@example.org';status=@{errorCode=0};deviceDetail=@{deviceId='known'};ipAddress='2001:db8::1'})
 }elseif($Uri -match 'interactiveUser'){
  $rows=@(foreach($i in 1..4){
   [pscustomobject]@{id="sign$i";createdDateTime="2026-05-01T10:0${i}:00Z";userPrincipalName='alex@example.org';appDisplayName='Microsoft Office'
    ipAddress='192.0.2.2';status=@{errorCode=$(if($scenario -eq 'risk' -and $i -lt 4){500121}else{0})}}
  })
 }
 return @{value=$rows}
}
'@ | Set-Content "$module/Microsoft.Graph.Authentication.psm1"
$exo=New-Item -ItemType Directory -Path (Join-Path $root 'ExchangeOnlineManagement')
@'
function Connect-ExchangeOnline {}
function Disconnect-ExchangeOnline {}
function Get-ConnectionInformation { @{UserPrincipalName='admin@example.org';TenantId='11111111-2222-3333-4444-555555555555'} }
function Search-UnifiedAuditLog {}
function Get-AcceptedDomain { @{DomainName='example.org'} }
function Get-Mailbox { [pscustomobject]@{PrimarySmtpAddress='alex@example.org';RecipientTypeDetails='UserMailbox';ForwardingAddress='lee@example.org'} }
function Get-Recipient { [pscustomobject]@{PrimarySmtpAddress='lee@example.org';RecipientTypeDetails='UserMailbox'} }
function Get-InboxRule {
 foreach($address in 'lee@example.org','other@example.net'){
  [pscustomobject]@{Enabled=$true;ForwardTo=$address;Name='Test'}
 }
 [pscustomobject]@{Enabled=$true;MarkAsRead=$true;Name='Routine'}
}
'@ | Set-Content "$exo/ExchangeOnlineManagement.psm1"
try{
 $env:PSModulePath=$root
 foreach($case in 'routine','risk','reuse'){
  $case | Set-Content "$root/case.txt"
  & (Join-Path $PSHOME ($IsWindows ? 'pwsh.exe' : 'pwsh')) -NoProfile -File "$root/M365-SecurityCheck.ps1" -OfflineGeo -OfflineAsn -OutputFolder "$root/$case" -ReportFolder "$root/$case-report" -EndUtc '2026-05-01T11:00:00Z'
  if($LASTEXITCODE){throw 'Collection failed'}
  $html=Get-Content -Raw -LiteralPath "$root/$case-report/Example Company-Report.html"
  $data=([regex]::Match($html,'id="data">(.*?)</script>').Groups[1].Value | ConvertFrom-Json)
  if($data.events[0].Code -eq 50173 -and $data.events[0].Explanation -notmatch 'revoked'){throw 'Missing revoked grant explanation'}
  if($data.events.Count -ne 10 -or $data.events.Protocol -notcontains 'IPv6' -or $data.events.Protocol -notcontains 'IPv4'){throw 'Missing events'}
  if($case -eq 'routine'){
   if(@($data.events | Where-Object Priority -lt 3).Count){throw 'Routine activity escalated'}
  }elseif($case -eq 'reuse'){
   if(@($data.events | Where-Object {$_.Priority -eq 1 -and $_.Explanation -match 'session reuse'}).Count -ne 1){throw 'Missed session reuse'}
  }else{
   if(@($data.events | Where-Object Critical).Count -ne 1 -or $data.links.Count -ne 2){throw 'Missed critical session'}
   if(@($data.events | Where-Object {$_.MfaSignal -and $_.Priority -eq 1}).Count -ne 2){throw 'Missed MFA burst or later success'}
  }
 }
 foreach($flag in '-FullExchange','-IncludeInternalForwarding'){
  & (Join-Path $PSHOME ($IsWindows ? 'pwsh.exe' : 'pwsh')) -NoProfile -File "$root/M365-SecurityCheck.ps1" -OfflineGeo -OfflineAsn -OutputFolder "$root/$flag" -ReportFolder "$root/$flag-report" -EndUtc 2026-05-01T11:00:00Z $flag
  if($LASTEXITCODE){throw 'Mailbox collection failed'}
  $html=Get-Content -Raw -LiteralPath "$root/$flag-report/Example Company-Report.html"
  $data=([regex]::Match($html,'id="data">(.*?)</script>').Groups[1].Value | ConvertFrom-Json)
  $expected=[int]($flag -eq '-IncludeInternalForwarding')
  if(!$data.fullExchange -or $data.forward.Count -ne $expected -or $data.rules.Count -ne (1+$expected) -or $data.rules.Scope -notcontains 'External'){throw "Unexpected forwarding filters for $flag"}
 }
 Write-Host "PASS: routine and high-risk scenarios in $root"
}finally{$env:PSModulePath=$originalPath}
