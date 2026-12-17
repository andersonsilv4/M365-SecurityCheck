#Requires -Version 7.4
[CmdletBinding()]
param(
 [ValidateRange(1,168)][int]$Hours=48,
 [datetimeoffset]$EndUtc=[datetimeoffset]::UtcNow,
 [string]$OutputFolder,
 [guid]$TenantId,
 [string]$ReportFolder=($IsWindows ? 'C:\BowesIT\M365-SecurityCheck' : (Join-Path $HOME 'BowesIT/M365-SecurityCheck')),
 [ValidateRange(2,100)][int]$Threshold=5,
 [ValidateRange(1,120)][int]$Minutes=15,
 [string[]]$OfficeUPN,
 [ValidateRange(2,50)][int]$MfaThreshold=3,
 [switch]$FullExchange,
 [switch]$IncludeInternalForwarding,
 [switch]$OfflineAsn,
 [switch]$OfflineGeo,
 [ValidateSet('IP2Location','DB-IP','MaxMind')][string]$GeoProvider='IP2Location',
 [ValidateRange(0,10000)][int]$GeoLimit=500,
 [ValidateSet('All','Graph','Exchange')][string]$Stage='All'
)
$ErrorActionPreference='Stop'
if($IncludeInternalForwarding){$FullExchange=$true}
# Only select a client profile after Graph has verified the tenant.
function Get-ClientProfile([guid]$Id){
 $directory=Join-Path $PSScriptRoot "tenants/$Id"
 if(!(Test-Path -LiteralPath $directory)){
  if($IsWindows){$null=[IO.Directory]::CreateDirectory($directory)}
  else{$null=[IO.Directory]::CreateDirectory($directory,[IO.UnixFileMode]'UserRead,UserWrite,UserExecute')}
 }
 $path=Join-Path $directory 'monitor.local.json'
 if(!(Test-Path -LiteralPath $path)){
  $profile=[ordered]@{tenant=$Id.ToString();adminAccounts=@();original=@();expanded=@();sessions=@()}
  $legacy=Join-Path $PSScriptRoot 'monitor.local.json'
  if(Test-Path -LiteralPath $legacy){
   try{
    $old=Get-Content -Raw -LiteralPath $legacy | ConvertFrom-Json
    if($old.tenant -and [guid]$old.tenant -eq $Id){
     foreach($key in 'original','expanded','sessions','providers','ipLookups'){
      if($null -ne $old.$key){$profile[$key]=$old.$key}
     }
     $profile.adminAccounts=@(@($old.adminAccounts)+@($old.admin) | Where-Object {$_} | Sort-Object -Unique)
     Write-Host "Importing matching settings from $legacy"
    }
   }catch{Write-Warning 'Cannot read legacy settings. Check the new client profile for missing indicators.'}
  }
  $profile | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $path -NoClobber
 }
 $profile=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
 if(!$profile.tenant -or [guid]$profile.tenant -ne $Id){throw "Tenant mismatch in $path"}
 Write-Host "Client settings: $path"
 return $profile
}
$tenant=$null
$admin=$null
$end=$EndUtc.UtcDateTime
$start=$end.AddHours(-$Hours)
function Iso([datetime]$time){$time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ',[cultureinfo]::InvariantCulture)}
function Save($name,$value){
 ConvertTo-Json -InputObject $value -Depth 24 -Compress | Set-Content -LiteralPath (Join-Path $OutputFolder "$name.json")
}
$coverage=[ordered]@{}
function Collect($name,[scriptblock]$query){
 $records=[Collections.Generic.List[object]]::new()
 $state='OK'
 try { & $query | ForEach-Object { $records.Add($_) } }
 catch {
  $state="INCOMPLETE ($($_.Exception.GetType().Name) $($_.Exception.Response.StatusCode))"
  Write-Warning "$name - $state"
 }
 if($state -ne 'OK'){Write-Warning "Check access and query limits for $name"}
 $coverage[$name]=[ordered]@{Status=$state;Count=$records.Count}
 Save $name $records
}
function GraphRows($path,$filter){
 $uri='https://graph.microsoft.com/'+$path
 if($filter){$uri+='?$filter='+[uri]::EscapeDataString($filter)}
 $visited=@{}
 while($uri){
  if($uri -notlike 'https://graph.microsoft.com/*' -or $visited[$uri]){throw 'Pagination'}
  $visited[$uri]=$true
  for($i=0;;$i++){
   try {$page=Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType PSObject; break}
   catch {
    if($i -ge 3 -or [int]$_.Exception.Response.StatusCode -notin 429,500,502,503,504){throw}
    Start-Sleep -Seconds ([math]::Max([math]::Pow(2,$i+1),[double]$_.Exception.Response.Headers.RetryAfter.Delta.TotalSeconds))
   }
  }
  if($null -eq $page.value){throw 'Invalid page'}
  foreach($row in $page.value){$row}
  $uri=$page.'@odata.nextLink'
 }
}
if($Stage -ne 'All' -and !(Test-Path -LiteralPath $OutputFolder -PathType Container)){throw 'Run without -Stage to create the report.'}
if($Stage -eq 'Graph'){
 Import-Module Microsoft.Graph.Authentication
 $options=@{}
 if($TenantId){$options.TenantId=$TenantId.ToString()}
 $scopes=@('AuditLog.Read.All','User.Read')
 if(!$FullExchange){$scopes+='AuditLogsQuery-Exchange.Read.All'}
 Write-Host 'Microsoft Graph · Sign in with the client administrator account.'
 Connect-MgGraph @options -Scopes $scopes -ContextScope Process -NoWelcome -UseDeviceAuthentication
 $context=Get-MgContext
 $tenant=([guid]$context.TenantId).ToString()
 $admin=[string]$context.Account
 if($tenant -eq [guid]::Empty.ToString() -or [string]::IsNullOrWhiteSpace($admin)){throw 'Graph identity unavailable'}
 if($options.TenantId -and $tenant -ne $options.TenantId){throw 'The signed-in tenant does not match -TenantId.'}
 Write-Host "Graph · $admin · tenant $tenant"
 $displayName=$null
 try{
  $org=Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/organization?$select=id,displayName' -OutputType PSObject
  $match=@($org.value | Where-Object {$_.id -eq $tenant})
  if($match.Count -eq 1){$displayName=([string]$match[0].displayName).Trim()}
 }catch{Write-Warning 'Microsoft Graph could not retrieve the organization name.'}
 if(!$displayName){$displayName=$tenant;Write-Warning 'Using the tenant ID for the report name.'}
 Save Identity ([ordered]@{Tenant=$tenant;Account=$admin;DisplayName=$displayName})
 foreach($type in 'interactiveUser','nonInteractiveUser','baseline'){
  Collect $type {
   $range="createdDateTime ge $(Iso $start) and createdDateTime le $(Iso $end)"
   $kind=$type
   if($type -eq 'baseline'){
    $range="createdDateTime ge $(Iso $start.AddDays(-7)) and createdDateTime lt $(Iso $start)"
    $kind='interactiveUser'
   }
   GraphRows beta/auditLogs/signIns "($range) and signInEventTypes/any(t: t eq '$kind')" |
    Select-Object id,createdDateTime,userPrincipalName,userId,ipAddress,autonomousSystemNumber,location,appDisplayName,appId,resourceDisplayName,clientAppUsed,isInteractive,status,correlationId,sessionId,deviceDetail,authenticationRequirement,authenticationDetails,conditionalAccessStatus,riskLevelDuringSignIn,riskLevelAggregated,riskState,riskEventTypes_v2,riskEventTypesV2,incomingTokenType,authenticationProtocol
  }
 }
 Collect Directory {
  GraphRows v1.0/auditLogs/directoryAudits "activityDateTime ge $(Iso $start) and activityDateTime le $(Iso $end)" |
   Where-Object activityDisplayName -Match 'security info|strong authentication|authentication information|authentication method|consent|permission grant|app role assignment|service principal|application|role|password|revoke|policy|credential' |
   ForEach-Object {
    [pscustomobject]@{Id=$_.id;UTC=$_.activityDateTime;Activity=$_.activityDisplayName;Result=$_.result
     Actor=$_.initiatedBy.user.userPrincipalName;App=$_.initiatedBy.app.displayName;IP=$_.initiatedBy.user.ipAddress
     Target=($_.targetResources | ForEach-Object {$_.userPrincipalName ?? $_.displayName}) -join ', '}
   }
 }
 if(!$FullExchange){
  Collect MailAudit {
   Write-Host 'Searching Exchange audit records in Microsoft Purview...'
   $root='https://graph.microsoft.com/v1.0/security/auditLog/queries'
   $body=@{
    displayName="M365 monitor $([guid]::NewGuid())"
    filterStartDateTime=(Iso $start)
    filterEndDateTime=(Iso $end)
    operationFilters=@('Send','SendAs','SendOnBehalf','New-InboxRule','Set-InboxRule','Remove-InboxRule','UpdateInboxRules','Set-Mailbox','Add-MailboxPermission','Add-RecipientPermission','New-TransportRule','Set-TransportRule')
   } | ConvertTo-Json
   $job=Invoke-MgGraphRequest -Method POST -Uri $root -Body $body -ContentType 'application/json' -OutputType PSObject
   if(!$job.id){throw 'Missing Purview search ID'}
   $id=[uri]::EscapeDataString($job.id)
   $deadline=[datetime]::UtcNow.AddMinutes(10)
   while($job.status -ne 'succeeded'){
    if($job.status -in 'failed','cancelled' -or [datetime]::UtcNow -gt $deadline){throw 'Purview search failed or timed out'}
    Start-Sleep -Seconds 10
    $job=Invoke-MgGraphRequest -Method GET -Uri "$root/$id" -OutputType PSObject
   }
   $unique=@{}
   GraphRows "v1.0/security/auditLog/queries/$id/records" $null | ForEach-Object {
    $a=$_.auditData
    if($a -is [string]){$a=$a | ConvertFrom-Json}
    $rid=$_.id ?? $a.Id
    $time=$_.createdDateTime ?? $a.CreationTime
    if(!$rid -or !$time){throw 'Invalid Purview record'}
    if(!$unique[$rid]){
     $unique[$rid]=$true
     [pscustomobject]@{Id=$rid;UTC=$time;Actor=$_.userPrincipalName ?? $a.UserId;Owner=$a.MailboxOwnerUPN
      Operation=$_.operation ?? $a.Operation;Result=$a.ResultStatus;IP=$_.clientIp ?? $a.ClientIP
      Session=$a.AppAccessContext.AADSessionId;Target=$a.ObjectId;MessageId=$a.Item.InternetMessageId}
    }
   }
  }
 }
 Save Graph $coverage
 Disconnect-MgGraph | Out-Null
 return
}
if($Stage -eq 'Exchange'){
 Import-Module ExchangeOnlineManagement
 $identity=Get-Content -LiteralPath (Join-Path $OutputFolder Identity.json) -Raw | ConvertFrom-Json
 if(!$identity.Tenant -or !$identity.Account){throw 'Missing Graph identity'}
 Write-Host "2/2 · Exchange Online — sign in as $($identity.Account)."
 Connect-ExchangeOnline -Device -ShowBanner:$false
 $connections=@(Get-ConnectionInformation)
 if($connections.Count -ne 1 -or $connections[0].TenantID -ne $identity.Tenant -or
    $connections[0].UserPrincipalName -ne $identity.Account){
  throw 'Exchange identity is unavailable or differs from Graph. Exchange queries cancelled.'
 }
 $queries=@{
  Changes='New-InboxRule','Set-InboxRule','Remove-InboxRule','UpdateInboxRules','Set-Mailbox','Add-MailboxPermission','Add-RecipientPermission','New-TransportRule','Set-TransportRule'
  Sends='Send','SendAs','SendOnBehalf'
 }
 foreach($key in $queries.Keys){
  Collect $key {
   $search=[guid]::NewGuid().ToString()
   $expected=0
   $count=0
   $unique=@{}
   do {
    $page=@(Search-UnifiedAuditLog -StartDate $start -EndDate $end -Operations $queries[$key] -SessionId $search -SessionCommand ReturnLargeSet -ResultSize 5000)
    foreach($item in $page){
     $a=$item.AuditData | ConvertFrom-Json
     if(!$a.Id -or !$a.CreationTime){throw 'Invalid audit record'}
     if($unique[$a.Id]){continue}
     $unique[$a.Id]=$true
     [pscustomobject]@{Id=$a.Id;UTC=$a.CreationTime;Actor=$a.UserId;Owner=$a.MailboxOwnerUPN;Operation=$a.Operation
      Result=$a.ResultStatus;IP=$a.ClientIPAddress ?? $a.ClientIP;Session=$a.AppAccessContext.AADSessionId
      Target=$a.ObjectId;MessageId=$a.Item.InternetMessageId;Parameters=($a.Parameters.Name -join ', ')}
    }
    $count+=$page.Count
    if($page.Count -and $page[0].ResultCount -gt $expected){$expected=[int]$page[0].ResultCount}
    if($count -ge 50000){throw 'Audit limit'}
   } while($page.Count)
   if($expected -gt $unique.Count){throw "Partial audit"}
  }
 }
 Collect Mailboxes {
  Get-Mailbox -ResultSize Unlimited | Select-Object @{n="PrimarySmtpAddress";e={[string]$_.PrimarySmtpAddress}},@{n="RecipientTypeDetails";e={[string]$_.RecipientTypeDetails}},@{n="ForwardingAddress";e={[string]$_.ForwardingAddress}},@{n="ForwardingSmtpAddress";e={[string]$_.ForwardingSmtpAddress}},DeliverToMailboxAndForward
 }
 Collect Domains { Get-AcceptedDomain | ForEach-Object {[string]$_.DomainName} }
 $domains=@(Get-Content -Raw -LiteralPath (Join-Path $OutputFolder Domains.json) | ConvertFrom-Json)
 # Only unique mailbox identities count as verified employees.
 $local=@{}
 Collect RecipientIndex {
  Get-Recipient -ResultSize Unlimited | ForEach-Object {
   $isMailbox=$_.RecipientTypeDetails -in 'UserMailbox','SharedMailbox','RoomMailbox','EquipmentMailbox'
   $entry=$_
   $names=@($entry.Name,$entry.DisplayName,$entry.Alias,$entry.LegacyExchangeDN,$entry.PrimarySmtpAddress,$entry.Identity)+@($entry.EmailAddresses)
   foreach($name in $names){
    $key=([string]$name -replace '^smtp:','').Trim()
    if(!$key){continue}
    if(!$isMailbox -or ($local.ContainsKey($key) -and $local[$key] -ne [string]$entry.PrimarySmtpAddress)){
     $local[$key]=$null
    }else{$local[$key]=[string]$entry.PrimarySmtpAddress}
   }
  }
  [pscustomobject]@{Keys=$local.Count}
 }
 function DestinationScope($dest){
  $raw=([string]$dest).Trim()
  $emails=[regex]::Matches("$raw $($dest.Address) $($dest.PrimarySmtpAddress)",'[^\s<>"\[\]:;]+@([a-zA-Z0-9.-]+)')
  $unknown=$false
  foreach($email in $emails){
   if($local[$email.Value]){continue}
   if($domains.Count -and $email.Groups[1].Value -notin $domains){return 'External'}
   $unknown=$true
  }
  if($unknown -or $coverage.RecipientIndex.Status -ne 'OK'){return 'Unverified'}
  if($emails.Count -or $local[$raw]){return 'Internal'}
  foreach($value in $dest.LegacyExchangeDN,$dest.Identity,$dest.Address){
   if($value -and $local[[string]$value]){return 'Internal'}
  }
  if($raw -match '\[EX:(.+?)\]' -and $local[$Matches[1]]){return 'Internal'}
  return 'Unverified'
 }
 Collect Forwarding {
  foreach($m in (Get-Content -Raw -LiteralPath (Join-Path $OutputFolder Mailboxes.json) | ConvertFrom-Json)){
   foreach($dest in $m.ForwardingAddress,$m.ForwardingSmtpAddress){
    if($dest){
     $scope=DestinationScope $dest
     if($scope -ne 'Internal' -or $IncludeInternalForwarding){[pscustomobject]@{Mailbox=$m.PrimarySmtpAddress;Destination=$dest;Scope=$scope}}
    }
   }
  }
 }
 Collect Rules {
  $failed=0
  foreach($m in (Get-Content -Raw -LiteralPath (Join-Path $OutputFolder Mailboxes.json) | ConvertFrom-Json)){
   if(!$m.PrimarySmtpAddress){$failed++;continue}
   if($m.RecipientTypeDetails -notin 'UserMailbox','SharedMailbox'){continue}
   try {
    Get-InboxRule -Mailbox ([string]$m.PrimarySmtpAddress) -IncludeHidden | Where-Object {
     $_.Enabled -and ($_.ForwardTo -or $_.RedirectTo -or $_.ForwardAsAttachmentTo -or $_.DeleteMessage -or $_.MarkAsRead -or $_.MoveToFolder)
    } | ForEach-Object {
     $scope="Internal"
     $targets=@(@($_.ForwardTo)+@($_.RedirectTo)+@($_.ForwardAsAttachmentTo) | Where-Object {$_})
     foreach($dest in $targets){
      if($null -eq $dest){continue}
      $kind=DestinationScope $dest
      if($kind -eq 'External'){$scope=$kind;break}
      if($kind -eq 'Unverified'){$scope=$kind}
     }
     if($scope -eq 'Internal' -and (!$IncludeInternalForwarding -or !$targets.Count)){[pscustomobject]@{Scope=$scope}}
     else {[pscustomobject]@{Scope=$scope;Mailbox=$m.PrimarySmtpAddress;Name=$_.Name;Destination=($targets -join ' / ');Description=$_.Description}}
    }
   } catch {$failed++; Write-Warning "Rules unavailable for $($m.PrimarySmtpAddress)"}
  }
  if($failed){throw 'Incomplete rules'}
 }
 Save Exchange $coverage
 Disconnect-ExchangeOnline -Confirm:$false
 return
}
$ReportFolder=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportFolder)
if(!(Test-Path -LiteralPath $ReportFolder -PathType Container)){
 if($IsWindows){$null=[IO.Directory]::CreateDirectory($ReportFolder)}
 else{$null=[IO.Directory]::CreateDirectory($ReportFolder,[IO.UnixFileMode]'UserRead,UserWrite,UserExecute')}
}
$OutputFolder=if($OutputFolder){(New-Item -ItemType Directory -Path $OutputFolder).FullName}
else{[IO.Directory]::CreateTempSubdirectory('Bowes-M365-').FullName}
Write-Host "Evidence folder: $OutputFolder"
if(!$IsWindows){[IO.File]::SetUnixFileMode($OutputFolder,[IO.UnixFileMode]'UserRead,UserWrite,UserExecute')}
function ReadData($name){
 $path=Join-Path $OutputFolder "$name.json"
 if(Test-Path -LiteralPath $path){Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -Depth 30}
}
$exe=Join-Path $PSHOME ($IsWindows ? 'pwsh.exe' : 'pwsh')
$partial=$false
foreach($part in 'Graph','Exchange'){
 if($part -eq 'Exchange'){
  $identity=ReadData Identity
  if(!$identity.Tenant -or !$identity.Account){
   $partial=$true
   $coverage.Exchange='Skipped because Graph identity was unavailable'
   break
  }
  $tenant=([guid]$identity.Tenant).ToString()
  if($TenantId -and $TenantId -ne [guid]$tenant){throw 'Unexpected tenant in Graph results.'}
  $config=Get-ClientProfile $tenant
  $admin=$identity.Account
  if(!$FullExchange){break}
 }
 $extra=@()
 if($TenantId){$extra+=@('-TenantId',$TenantId.ToString())}
 if($FullExchange){$extra+="-FullExchange"}
 if($IncludeInternalForwarding){$extra+="-IncludeInternalForwarding"}
 & $exe -NoProfile -File $PSCommandPath -Stage $part -Hours $Hours -EndUtc $end.ToString('o') -OutputFolder $OutputFolder @extra
 if($LASTEXITCODE -ne 0){$partial=$true; $coverage[$part]="FAILED ($LASTEXITCODE)"}
 foreach($p in (ReadData $part).PSObject.Properties){
  if(!$p.Name){continue}
  $coverage[$p.Name]="$($p.Value.Status) · $($p.Value.Count)"
  if($p.Value.Status -ne 'OK'){$partial=$true}
 }
}
if(!$tenant){throw "No verified tenant. See $OutputFolder for diagnostics."}
$original=@($config.original | Where-Object {$_})
$expanded=@($config.expanded | Where-Object {$_})
$sessions=@($config.sessions | Where-Object {$_})
$admins=@($admin)+@($config.adminAccounts)
$known=@{}
$history=@{}
foreach($s in (ReadData baseline)){
 if($s.status.errorCode -eq 0 -and $s.userPrincipalName){
  $history[$s.userPrincipalName]=1
  foreach($v in $s.ipAddress,$s.location.countryOrRegion,$s.deviceDetail.deviceId){
   if($v){$known["$($s.userPrincipalName)|$v"]=1}
  }
 }
}
$ids=@{}
$events=@(foreach($kind in 'interactiveUser','nonInteractiveUser'){
 foreach($s in (ReadData $kind)){
  if($s.id -and $ids[$s.id]){continue}
  if($s.id){$ids[$s.id]=1}
  $code=$s.status.errorCode
  $result=if($null -eq $code){'Unknown'}elseif($code -eq 0){'Success'}elseif($code -in 50076,50079,50158,50074,50140,50199){'Challenge'}else{'Failed'}
  [pscustomobject]@{Time=([datetimeoffset]$s.createdDateTime).UtcDateTime;User=[string]$s.userPrincipalName;IP=$s.ipAddress
   Result=$result;Code=$code;App=$s.appDisplayName;Type=$kind;Source=$s;Reasons=@();Priority=3;MfaSignal=$false;Legacy=$false}
 }
} ) | Sort-Object Time
$events=@($events)
function Flag($event,$level,$reason){
 $event.Priority=[math]::Min([int]$event.Priority,[int]$level)
 $event.Reasons+=$reason
}
$lastRisk=@{}
$bySession=@{}
$sessionDevices=@{}
$failures=@{}
$mfaFailures=@{}
$spray=@{}
$office=@{}
foreach($e in $events){
 $s=$e.Source
 $u=$e.User
 $ok=$e.Result -eq 'Success'
 $level=$ok ? 1 : 2
 if($s.sessionId -in $sessions){Flag $e $level 'Session matches a previous incident'}
 if($e.IP -in $original){Flag $e $level 'IP matches a previous incident'}
 elseif($e.IP -in $expanded){Flag $e 3 'Previously associated IP, possibly shared'}
 $risk=@(@($s.riskEventTypes_v2)+@($s.riskEventTypesV2) | Where-Object {$_ -and $_ -notin 'none','hidden','unknownFutureValue'})
 if($risk.Count -or $s.riskLevelDuringSignIn -in 'medium','high' -or $s.riskLevelAggregated -in 'medium','high' -or $s.riskState -in 'atRisk','confirmedCompromised'){
  Flag $e $level "Microsoft reported risk $($s.riskState) $($risk -join ', ')"
 }
 # A client protocol alone cannot establish that a password was used.
 $e.Legacy=$s.clientAppUsed -in 'IMAP','IMAP4','POP','POP3','SMTP','Authenticated SMTP','Exchange ActiveSync','Other clients' -or $s.authenticationProtocol -eq 'ropc'
 if($ok -and $s.authenticationProtocol -eq 'ropc'){
  Flag $e 2 'Password grant (ROPC) succeeded. Confirm that the application is authorized.'
 }
 if($e.Code -eq 500121){$e.MfaSignal=$true}
 $details=(@($s.authenticationDetails.authenticationStepResultDetail)+@($s.status.additionalDetails)) -join ' '
 if($details -match 'fraud reported|reported fraud|reported suspicious activity'){
  $e.MfaSignal=$true
  Flag $e 1 'The authentication log contains a fraud report. Contact the account owner immediately.'
 }
 if(!$u){continue}
 if($ok -and $e.IP -and $spray[$e.IP] -and $spray[$e.IP][$u] -ge $e.Time.AddMinutes(-$Minutes)){
  $recentUsers=@($spray[$e.IP].Values | Where-Object {$_ -ge $e.Time.AddMinutes(-$Minutes)})
  if($recentUsers.Count -ge $Threshold){Flag $e 1 'Sign-in from a network that tried multiple accounts'}
 }
 if($ok -and $e.Type -eq 'interactiveUser' -and $coverage.baseline -like 'OK*' -and $history[$u]){
  $country=$s.location.countryOrRegion
  $device=$s.deviceDetail.deviceId
  if($country -and $device -and !$known["$u|$country"] -and !$known["$u|$device"]){
   Flag $e 2 'Both country and device are new for this account over seven days. Check travel and VPN use.'
  }elseif($e.IP -and !$known["$u|$($e.IP)"]){
   Flag $e 3 'IP absent from recent sign-ins.'
  }
 }
 if(!$failures[$u]){$failures[$u]=[Collections.Generic.Queue[object]]::new()}
 $q=$failures[$u]
 $cut=$e.Time.AddMinutes(-$Minutes)
 while($q.Count -and $q.Peek().Time -lt $cut){$null=$q.Dequeue()}
 # Count separate failed MFA requests, not the number of logged steps.
 if(!$mfaFailures[$u]){$mfaFailures[$u]=[Collections.Generic.Queue[object]]::new()}
 $mq=$mfaFailures[$u]
 while($mq.Count -and $mq.Peek().Time -lt $cut){$null=$mq.Dequeue()}
 if($e.Code -eq 500121){
  $mq.Enqueue($e)
  if($mq.Count -eq $MfaThreshold){
   Flag $e 1 "$MfaThreshold failed MFA requests in $Minutes minutes. Check for repeated unsolicited prompts. Failure does not prove rejection."
  }
 }
 if($ok -and $mq.Count -ge $MfaThreshold){
  $e.MfaSignal=$true
  Flag $e 1 "Access succeeded after $($mq.Count) failed MFA requests. Verify the device and check for unexpected prompts."
  $mq.Clear()
 }
 if($e.Code -in 50126,50053,500121){
  $q.Enqueue($e)
  if($q.Count -eq $Threshold){Flag $e 2 "$Threshold password, lockout or MFA failures in $Minutes min"}
  if($e.IP -and $e.Code -eq 50126){
   if(!$spray[$e.IP]){$spray[$e.IP]=@{}}
   $users=$spray[$e.IP]
   foreach($key in @($users.Keys)){if($users[$key] -lt $cut){$users.Remove($key)}}
   $already=$users.ContainsKey($u)
   $users[$u]=$e.Time
   if($users.Count -eq $Threshold -and !$already){Flag $e 2 "Possible password spraying. One IP tried $($users.Count) accounts in $Minutes minutes. Check for a shared gateway."}
  }
 }
 if($ok){
  # Compare explicit device IDs, never display names or city estimates.
  if($s.sessionId -and $s.deviceDetail.deviceId -and $s.location.countryOrRegion){
   $sessionKey="$u|$($s.sessionId)"
   $previous=$sessionDevices[$sessionKey]
   if($previous -and ($e.Time-$previous.Time).TotalHours -le 1 -and
      $previous.Source.deviceDetail.deviceId -ne $s.deviceDetail.deviceId -and
      $previous.Source.location.countryOrRegion -ne $s.location.countryOrRegion){
    Flag $e 1 "Same session on different device IDs and in different reported countries within one hour. Check for session reuse, travel or VPN activity. Earlier event $($previous.Source.id)."
   }
   $sessionDevices[$sessionKey]=$e
  }
  if($q.Count -ge $Threshold){
   $sameDevice=$s.deviceDetail.deviceId -and $known["$u|$($s.deviceDetail.deviceId)"]
   $sameSource=$e.IP -and $known["$u|$($e.IP)"]
   $familiar=($sameDevice -or $sameSource) -and $coverage.baseline -like 'OK*'
   $severity=if($e.Type -ne 'interactiveUser' -and $familiar){3}elseif($familiar -or $e.Type -ne 'interactiveUser'){2}else{1}
   Flag $e $severity "Sign-in succeeded after $($q.Count) failed attempts in $Minutes min. Confirm the retries with the employee."
   $q.Clear()
  }
  if($s.sessionId -and $e.Priority -eq 1){
   $index="$u|$($s.sessionId)"
   if(!$bySession[$index]){$bySession[$index]=[Collections.Generic.List[object]]::new()}
   $bySession[$index].Add($e)
  }
  if($e.Priority -eq 1){
   if(!$lastRisk[$u]){$lastRisk[$u]=[Collections.Generic.List[object]]::new()}
   $lastRisk[$u].Add($e)
  }
 }
 if($u -notin $admins -and (!$OfficeUPN -or $u -in $OfficeUPN) -and $e.App -match 'Office|Word|Authentication Broker|Microsoft 365'){
  $key="$u|$($e.App)|$($s.resourceDisplayName)|$($s.deviceDetail.deviceId)|$($e.Type)"
  if(!$office[$key]){$office[$key]=[Collections.Generic.List[object]]::new()}
  $office[$key].Add($e)
 }
}
$patterns=@(foreach($list in $office.Values){
 $queue=[Collections.Generic.Queue[object]]::new()
 $peak=0
 $after=$null
 foreach($e in $list){
  if($e.Result -eq 'Success'){
   if($peak -ge $Threshold -and !$after -and $e.Time -gt $hit.Time){$after=$e}
   continue
  }
  if($e.Result -eq 'Unknown'){continue}
  $queue.Enqueue($e)
  while($queue.Peek().Time -lt $e.Time.AddMinutes(-$Minutes)){$null=$queue.Dequeue()}
  if($queue.Count -gt $peak){$peak=$queue.Count;$hit=$e;$after=$null;$codes=($queue | ForEach-Object Code) -join ', '}
 }
 if($peak -ge $Threshold){
  [pscustomobject]@{Conta=$hit.User;App=$hit.App;Recurso=$hit.Source.resourceDisplayName;Dispositivo=$hit.Source.deviceDetail.deviceId;Tipo=$hit.Type;Pico=$peak;UTC=(Iso $hit.Time);Códigos=$codes;SuccessUTC=$(if($after){Iso $after.Time});CA=$after.Source.conditionalAccessStatus;Requisito=$after.Source.authenticationRequirement}
 }
})
$rules=@(ReadData Rules)
$internal=@($rules | Where-Object Scope -eq Internal).Count
$changes=@(ReadData Changes)
$sends=@(ReadData Sends)+@(ReadData MailAudit)
$links=@(foreach($a in ($sends+$changes)){
 if(!$a.Actor){continue}
 $match=$null
 $basis='Same account and session'
 $candidates=$bySession["$($a.Actor)|$($a.Session)"]
 if(!$a.Session){$candidates=$lastRisk[$a.Actor];$basis='Account and time only, weak link'}
 $when=([datetimeoffset]$a.UTC).UtcDateTime
 for($j=$candidates.Count-1;$j -ge 0;$j--){
  $candidate=$candidates[$j]
  if($candidate.Time -gt $when){continue}
  if(($when-$candidate.Time).TotalHours -le 2){$match=$candidate}
  break
 }
 if(!$match){continue}
 if(!$a.Session -and $a.Operation -eq 'Send'){continue}
 $action=switch($a.Operation){
  'Send' {'Mailbox send operation'}
  'SendAs' {'Send as another mailbox'}
  'SendOnBehalf' {'Send on behalf of another mailbox'}
  'Set-Mailbox' {'Mailbox settings change'}
  'Add-MailboxPermission' {'Mailbox access grant'}
  'Add-RecipientPermission' {'Permission to send as another mailbox'}
  default {if($a.Operation -match 'Rule'){"Mail rule activity ($($a.Operation))"}else{$a.Operation}}
 }
 [pscustomobject]@{Account=$a.Actor;LoginEvent=$match.Source.id;Session=$a.Session;Operation=$a.Operation;LoginUTC=(Iso $match.Time);Reason=$match.Reasons -join ' / ';Evidence=$basis;Action=$action;Result=$a.Result;ActionUTC=(Iso $when);Mailbox=$a.Owner;ID=$a.Id}
})
# Require successful send and rule operations in the same flagged session.
$critical=@(foreach($bucket in ($links | Where-Object {
 $_.LoginEvent -and $_.Evidence -eq 'Same account and session' -and $_.Result -in 'True','Success','Succeeded'
} | Group-Object Account,Session)){
 $operations=$bucket.Group.Operation
 if(($operations -match '^Send') -and ($operations -match '^(New-InboxRule|Set-InboxRule|UpdateInboxRules|New-TransportRule|Set-TransportRule)$')){
  ($bucket.Group | Sort-Object LoginUTC | Select-Object -First 1).LoginEvent
 }
})
$alerts=@($events | Where-Object Priority -lt 3 | Sort-Object Priority,@{Expression='Time';Descending=$true})
$high=@($alerts | Where-Object Priority -eq 1).Count
$success=@($events | Where-Object Result -eq Success).Count
$unknown=@($events | Where-Object Result -eq Unknown).Count
function ExplainCode($code){
 switch([string]$code){
  '50173' {'Microsoft revoked the session the app tried to reuse. Ask if the password was reset or an admin signed the user out. If this is a trusted device, have the user sign in again.'}
  '50057' {'The account is disabled. Check whether an old profile is still trying to connect. Confirm the account status before taking action.'}
  '50140' {'Microsoft asked whether to stay signed in. This can be a normal sign-in prompt.'}
  '50199' {'Microsoft asked the user to confirm the app. Check whether the prompt was expected.'}
  '65001' {'The app lacks consent. Verify the publisher and requested permissions before considering approval.'}
  '65002' {'This Microsoft app lacks the required preauthorization to access another service. Check the app and resource in Entra.'}
  '50126' {'The username or password was rejected. Check for a saved old password.'}
  '50053' {'Microsoft locked the account or blocked the source. Check the failure reason.'}
  '500121' {'Multi-factor authentication failed. Ask whether the user rejected an unexpected prompt.'}
  '53003' {'A Conditional Access policy blocked access. Review the policy decision.'}
  '50076' {'A second verification step was requested. This can be normal.'}
  '50074' {'Additional verification was required but not completed.'}
  '50079' {'The user was asked to register a verification method.'}
  '50158' {'An external security check was required.'}
  '70043' {'The sign-in frequency policy expired a refresh token. Sign in again.'}
  '700082' {'A saved session expired through inactivity. Sign in again.'}
  '50058' {'The app could not find a signed-in session. Check the Office account.'}
  '0' {'Access granted.'}
  default {'Check the Microsoft failure reason in the sign-in details.'}
 }
}
# Explicit tenant labels take precedence over external ASN results.
$providers=@{}
foreach($property in $config.providers.PSObject.Properties){
 if($property.Name){$providers[$property.Name]=$property.Value}
}
# Look up only public AS numbers. Never send sign-in data or Graph credentials.
$lookupBudget=[Diagnostics.Stopwatch]::StartNew()
function ResolveOperator([string]$number){
 $label=$null
 if($number -notmatch '^[1-9][0-9]{0,9}$' -or [long]$number -ge 4294967295){return}
 if($providers.ContainsKey($number)){return $providers[$number]}
 $providers[$number]=$null
 if($OfflineAsn -or $lookupBudget.Elapsed.TotalSeconds -gt 30){return}
 $request=@{TimeoutSec=4;MaximumRedirection=0;ErrorAction='Stop'}
 try{
  $response=Invoke-RestMethod @request -Uri "https://stat.ripe.net/data/as-overview/data.json?resource=AS$number"
  if($response.data.resource -in @("AS$number",$number)){$label=$response.data.holder}
 }catch{}
 if(!$label){
  try{
   $info=Invoke-RestMethod @request -Uri "https://raw.githubusercontent.com/ipverse/asn-ip/master/as/$number/aggregated.json"
   if([string]$info.asn -eq $number){$label=$info.metadata.description}
  }catch{}
 }
 if($label -is [string] -and $label.Length -le 160 -and $label.Trim()){
  $providers[$number]=$label.Trim()
  return $providers[$number]
 }
}
$staffIPs=@{}
foreach($entry in $events){
 if($entry.Result -ne 'Success' -or !$entry.IP -or !$entry.User -or $entry.User -in $admins){continue}
 if(!$staffIPs[$entry.IP]){$staffIPs[$entry.IP]=@{}}
 $staffIPs[$entry.IP][$entry.User]=$true
}
# Optional, manually recorded lookup results never affect sign-in risk.
$ipNotes=@{}
foreach($property in $config.ipLookups.PSObject.Properties){
 if($property.Name -and $property.Value -is [string]){$ipNotes[$property.Name]=$property.Value}
}
# Public geolocation is separate from authentication and risk classification.
# Reserve requests before sending them, including failed attempts. This counter
# covers only processes sharing this local folder, not the entire office NAT.
function ReserveGeoRequest {
 $clock=[TimeZoneInfo]::ConvertTimeBySystemTimeZoneId([datetimeoffset]::UtcNow,'Europe/Paris')
 $today=$clock.ToString('yyyy-MM-dd',[cultureinfo]::InvariantCulture)
 $quotaPath=Join-Path $PSScriptRoot "$geoPrefix.quota.local.json"
 $lock=$null
 try{
  $lock=[IO.File]::Open("$quotaPath.lock",'OpenOrCreate','ReadWrite','None')
  $used=0
  if(Test-Path -LiteralPath $quotaPath){
   $record=Get-Content -LiteralPath $quotaPath -Raw | ConvertFrom-Json
   if(!$record.Day -or $null -eq $record.Used){throw 'Invalid counter'}
   if($record.Day -eq $today){$used=[int]$record.Used}
  }
  $geoState.Today=$used
  if($used -ge $GeoLimit){return $false}
  $geoState.Today++
  @{Day=$today;Used=$geoState.Today} | ConvertTo-Json -Compress | Set-Content -LiteralPath "$quotaPath.tmp.json"
  [IO.File]::Move("$quotaPath.tmp.json",$quotaPath,$true)
  return $true
 }catch{
  Write-Warning 'Location request counter unavailable. Lookups paused.'
  return $false
 }finally{if($lock){$lock.Dispose()}}
}
# Normalize casing for the matching HTML column and separate provider caches.
$GeoProvider=switch($GeoProvider){'IP2Location'{'IP2Location'} 'MaxMind'{'MaxMind'} default{'DB-IP'}}
if($GeoProvider -eq 'IP2Location' -and !$PSBoundParameters.ContainsKey('GeoLimit')){$GeoLimit=1000}
$geoCache=@{}
$geoState=@{Paused=$false;Today=$null;DailyLimit=$GeoLimit;Calls=0;Reused=0;Skipped=0;Unavailable=0}
$diskCache=@{}
$geoPrefix=if($GeoProvider -eq 'IP2Location'){'geo.ip2location'}elseif($GeoProvider -eq 'MaxMind'){'geo.maxmind'}else{'geo'}
$cachePath=Join-Path $PSScriptRoot "tenants/$tenant/$geoPrefix.local.json"
$geoAuth=@{}
if(!$OfflineGeo -and $GeoProvider -eq 'MaxMind'){
 $geoAuth.Authentication='Basic'
 $geoAuth.Credential=Get-Credential -Message 'MaxMind GeoLite City: enter the account ID as the username and the licence key as the password.'
 if(!$geoAuth.Credential){throw 'MaxMind credentials are required for this provider.'}
}
if(!$OfflineGeo -and (Test-Path -LiteralPath $cachePath)){
 try{
  $previous=Get-Content -Raw -LiteralPath $cachePath | ConvertFrom-Json -AsHashtable
  $now=[datetimeoffset]::UtcNow.ToUnixTimeSeconds()
  foreach($entry in $previous.GetEnumerator()){
   if($entry.Value.At -gt ($now-86400) -and $entry.Value.At -le $now -and $entry.Value.Place -is [string]){
    $diskCache[$entry.Key]=$entry.Value
   }
  }
 }catch{Write-Warning 'Location cache unreadable. Refreshing results.'}
}
if(!$OfflineGeo){Write-Host "IP location provider · $GeoProvider · -OfflineGeo disables lookups."}
function PublicLocation([string]$address){
 if($OfflineGeo){return 'Disabled'}
 $ip=$null
 if($address.Contains('%') -or ![ipaddress]::TryParse($address,[ref]$ip)){return 'Invalid or missing IP'}
 if($ip.IsIPv4MappedToIPv6){$ip=$ip.MapToIPv4()}
 $key=$ip.ToString()
 $bytes=$ip.GetAddressBytes()
 if($bytes.Length -eq 4){
  if($key -match '^(0|10|127)\.|^169\.254\.|^172\.(1[6-9]|2[0-9]|3[01])\.|^192\.(168\.|0\.(0|2)\.|88\.99\.)|^198\.(18\.|19\.|51\.100\.)|^203\.0\.113\.' -or
     $bytes[0] -ge 224 -or ($bytes[0] -eq 100 -and $bytes[1] -ge 64 -and $bytes[1] -le 127)){return 'Non-public IP'}
 }elseif(($bytes[0] -band 224) -ne 32 -or $key -match '^(2001:(db8|[0-9a-f]{1,2}|1[0-9a-f]{2}):|2001::|2002:|3fff:[0-9a-f]{1,3}:|3fff::)'){
  return 'Non-public IP'
 }
 if($geoCache.ContainsKey($key)){return $geoCache[$key]}
 if($diskCache.Contains($key)){
  $geoState.Reused++
  $geoCache[$key]=$diskCache[$key].Place
  return $geoCache[$key]
 }
 if($geoState.Paused -or !(ReserveGeoRequest)){
  $geoState.Paused=$true
  $geoState.Skipped++
  $geoCache[$key]='Lookup paused or limit reached'
  return $geoCache[$key]
 }
 $geoState.Calls++
 $geoCache[$key]='Unavailable'
 try{
  $parts=@()
  $radius=$null
  $networkName=$null
  $networkId=$null
  $proxy=$null
  if($GeoProvider -eq 'IP2Location'){
   $uri='https://api.ip2location.io/?ip='+[uri]::EscapeDataString($key)
   $result=Invoke-RestMethod -Uri $uri -TimeoutSec 5 -MaximumRedirection 0 -ErrorAction Stop
   if($result.error){
    if($result.error.error_message -match 'quota|limit|credit'){$geoState.Paused=$true}
   }elseif($result.ip -and $ip.Equals([ipaddress]$result.ip)){
    $parts=@($result.city_name,$result.region_name,$result.country_code)
    if([string]$result.asn -match '^[1-9][0-9]{0,9}$'){$networkId=[string]$result.asn}
    if($result.as -is [string] -and $result.as -ne '-' -and $result.as.Length -le 160){$networkName=$result.as}
    if($result.is_proxy -is [bool]){$proxy=$result.is_proxy}
   }
  }elseif($GeoProvider -eq 'MaxMind'){
   $result=Invoke-RestMethod @geoAuth -Uri "https://geolite.info/geoip/v2.1/city/$key" -TimeoutSec 5 -MaximumRedirection 0 -ErrorAction Stop
   if($result.traits.ip_address -and $ip.Equals([ipaddress]$result.traits.ip_address)){
    $region=if($result.subdivisions){$result.subdivisions[-1].names.en}
    $parts=@($result.city.names.en,$region,$result.country.iso_code)
    $radius=$result.location.accuracy_radius
   }
  }else{
   $result=Invoke-RestMethod -Uri "https://api.db-ip.com/v2/free/$key" -TimeoutSec 4 -MaximumRedirection 0 -ErrorAction Stop
   if($result.errorCode -eq 'OVER_QUERY_LIMIT'){$geoState.Paused=$true}
   if($result.ipAddress -and $ip.Equals([ipaddress]$result.ipAddress)){
    $parts=@($result.city,$result.stateProv,$result.countryCode)
   }
  }
  $valid=@($parts | Where-Object {$_ -is [string] -and $_.Trim() -and $_ -ne '-' -and $_.Length -le 120})
  if($valid.Count){
   $geoCache[$key]=$valid -join ', '
   if($radius){$geoCache[$key]+=" (accuracy radius: $radius km)"}
   $diskCache[$key]=@{At=[datetimeoffset]::UtcNow.ToUnixTimeSeconds();Place=$geoCache[$key];ASN=$networkId;Operator=$networkName;Proxy=$proxy}
  }
 }catch{
  if([int]$_.Exception.Response.StatusCode -in 401,403,429){$geoState.Paused=$true}
 }
 if($geoCache[$key] -eq 'Unavailable'){
  $geoState.Unavailable++
  if($geoState.Unavailable -ge 3 -and $geoState.Unavailable -eq $geoState.Calls){$geoState.Paused=$true}
 }
 return $geoCache[$key]
}
# Resolve high-priority addresses first. All report views use this same snapshot.
$places=@{}
foreach($event in ($alerts+$events)){
 $address=[string]$event.IP
 if(!$places.ContainsKey($address)){$places[$address]=PublicLocation $address}
}
if(!$OfflineGeo -and ($diskCache.Count -or (Test-Path -LiteralPath $cachePath))){
 try{
  $tempCache="$cachePath.$([guid]::NewGuid()).json"
  $diskCache | ConvertTo-Json -Depth 4 -Compress | Set-Content -LiteralPath $tempCache
  if(!$IsWindows){[IO.File]::SetUnixFileMode($tempCache,[IO.UnixFileMode]'UserRead,UserWrite')}
  [IO.File]::Move($tempCache,$cachePath,$true)
 }catch{Write-Warning 'Could not save the location cache.'}
}
$lookupBudget.Restart()
function AccessRows($items){
 foreach($e in $items){
  $s=$e.Source
  $asn=[string]$s.autonomousSystemNumber
  $info=$null
  $address=$null
  if($GeoProvider -eq 'IP2Location' -and [ipaddress]::TryParse([string]$e.IP,[ref]$address)){
   if($address.IsIPv4MappedToIPv6){$address=$address.MapToIPv4()}
   $info=$diskCache[$address.ToString()]
   if(!$asn -or $asn -eq '0'){$asn=[string]$info.ASN}
  }
  $provider=if($info.Operator -and $info.ASN -eq $asn -and !$providers.ContainsKey($asn)){$info.Operator}else{ResolveOperator $asn}
  $shared=if($e.IP -and $staffIPs[$e.IP]){$staffIPs[$e.IP].Count}
  $network=if(!$asn -or $asn -eq '0'){'Unknown'}elseif($provider){"$provider (AS$asn)"}else{"AS$asn (operator unknown)"}
  $parsed=$null
  $family='Unknown'
  if([ipaddress]::TryParse([string]$e.IP,[ref]$parsed)){
   $family=if($parsed.IsIPv4MappedToIPv6 -or $parsed.AddressFamily -eq 'InterNetwork'){'IPv4'}else{'IPv6'}
  }
  # Network type requires explicit evidence. A carrier name or phone app is insufficient.
  $category='Unclassified'
  if($e.IP -and $config.networkTypes){
   $configured=$config.networkTypes.PSObject.Properties[[string]$e.IP].Value
   if($configured -in 'Mobile','VPN','Hosting','Office','Proxy'){$category=$configured}
  }
  if($info.Proxy -eq $true){$category='Proxy'}
  $place=(@($s.location.city,$s.location.state,$s.location.countryOrRegion) | Where-Object {$_}) -join ', '
  $what=if($e.Reasons.Count){($e.Reasons | Sort-Object {$_ -like 'IP absent*'}) -join ' / '}else{ExplainCode $e.Code}
  if($e.Reasons.Count -and $e.Result -ne 'Success'){$what+=" $(ExplainCode $e.Code)"}
  [pscustomobject]@{Account=$e.User;Priority=$e.Priority;Critical=($s.id -in $critical)
   Protocol=$family;Category=$category;MfaSignal=$e.MfaSignal;Legacy=$e.Legacy
   AppId=$s.appId;Resource=$s.resourceDisplayName;FailureReason=$s.status.failureReason
   Client=$s.clientAppUsed;Requirement=$s.authenticationRequirement;Policy=$s.conditionalAccessStatus
   Admin=($e.User -in $admins);UTC=(Iso $e.Time);Outcome=$e.Result;Explanation=$what;Application=$e.App
   Location=($place ? $place : 'Unknown')
   'Location source'=($place ? 'Microsoft 365 (Entra ID)' : 'Unavailable in Entra ID')
   "Public location ($GeoProvider)"=$places[[string]$e.IP]
   ProxySignal=$(if($info.Proxy -is [bool]){if($info.Proxy){'Proxy detected'}else{'No proxy detected'}})
   'External IP lookup (manual)'=($ipNotes[[string]$e.IP] ?? 'Not recorded')
   Network=$network;IP=$e.IP;'Staff accounts on IP'=$shared;Device=$s.deviceDetail.displayName
   Method=($e.Type -eq 'interactiveUser' ? 'Interactive' : 'Background');Code=$e.Code;Event=$s.id}
 }
}
$officeRows=@(foreach($pattern in $patterns){
 $meaning=foreach($code in ($pattern.Códigos -split ', ' | Sort-Object -Unique)){"$code · $(ExplainCode $code)"}
 $follow=if($pattern.SuccessUTC){"Access succeeded at $($pattern.SuccessUTC). Ask if prompts continued."}else{'No later success observed in this group. Check the device and account.'}
 [pscustomobject]@{Account=$pattern.Conta;Application=$pattern.App;Activity=($pattern.Tipo -eq 'interactiveUser' ? 'Interactive' : 'Background')
  Observation="$($pattern.Pico) unsuccessful requests or challenges in $Minutes min ending $($pattern.UTC)"
  Explanation=$meaning -join ' / ';FollowUp=$follow}
})
$staff=@($alerts | Where-Object User -NotIn $admins)
$priority=@($staff | Where-Object Priority -eq 1)
$review=@($staff | Where-Object Priority -eq 2)
$staffLinks=@($links | Where-Object Account -NotIn $admins)
$adminAlerts=@($alerts | Where-Object User -In $admins)
$adminLinks=@($links | Where-Object Account -In $admins)
$directory=@(ReadData Directory)
$staffChanges=@($directory | Where-Object {$_.Actor -notin $admins -and $_.Activity -match 'consent|permission grant|role member|credential|authentication method|security info|policy|strong authentication|authentication information'})
$staffRules=@($rules | Where-Object {$_.Mailbox -and $_.Mailbox -notin $admins})
$forward=@(ReadData Forwarding)
$adminRules=@($rules | Where-Object {$_.Mailbox -and $_.Mailbox -in $admins})
$state=$partial ? 'INCOMPLETE DATA' : 'SEARCHES COMPLETED'
$headline=if($priority.Count){'Investigate high-priority staff activity'}elseif($partial){'Resolve missing data before drawing conclusions'}elseif(!$events.Count){'No sign-in data returned'}elseif($review.Count){'Review unusual activity with staff'}else{'No high-priority staff sign-ins detected'}
$missing=($coverage.Keys | Where-Object {$coverage[$_] -notlike 'OK*'}) -join ', '
$mode=if($FullExchange -and $coverage.Rules -like 'OK*' -and $coverage.Mailboxes -like 'OK*'){"Current forwarding and enabled inbox rules checked where available."}elseif($FullExchange){'Current mailbox settings could not be fully verified.'}else{'Exchange audit history only. Run with -FullExchange to inspect current forwarding and inbox rules.'}

$tenantName=([string]$identity.DisplayName -replace '[<>:"/\\|?*\x00-\x1f]','_').Trim(' ','.')
if(!$tenantName){$tenantName=$tenant}
if($tenantName.Length -gt 120){$tenantName=$tenantName.Substring(0,120).TrimEnd(' ','.')}
$view=[ordered]@{
 fullExchange=[bool]$FullExchange;includeInternal=[bool]$IncludeInternalForwarding;minutes=$Minutes;threshold=$Threshold
 organization=$identity.DisplayName
 start=(Iso $start);end=(Iso $end);status=$state;missing=$missing;headline=$headline;mode=$mode
 events=@(AccessRows $events);links=$staffLinks;adminLinks=$adminLinks;office=$officeRows
 changes=$staffChanges;adminChanges=@($directory | Where-Object {$_.Actor -in $admins})
 rules=$staffRules;adminRules=$adminRules;forward=@($forward | Where-Object Mailbox -NotIn $admins)
 adminForward=@($forward | Where-Object Mailbox -In $admins)
 sources=@(foreach($k in $coverage.Keys){[pscustomobject]@{Source=$k;Status=$coverage[$k]}})
 provider=$GeoProvider;geo=$geoState;offline=[bool]$OfflineGeo
}
# Escape angle brackets before embedding untrusted log text in an inert JSON block.
$json=ConvertTo-Json -InputObject $view -Depth 16 -Compress -EscapeHandling EscapeHtml
$nonce=[guid]::NewGuid().ToString('N')
$template=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Bowes.template.html') -Raw
$html=$template.Replace('@@NONCE@@',$nonce).Replace('@@DATA@@',$json)
$marker="<meta name=`"bowes-tenant`" content=`"$tenant`">"
$html=$html.Replace('<!doctype html>',"<!doctype html>`n$marker")
$path=Join-Path $ReportFolder "$tenantName-Report.html"
if([IO.File]::Exists($path)){
 $header=Get-Content -LiteralPath $path -TotalCount 2
 if($header -notcontains $marker){
  # Two organizations can share a display name.
  $path=Join-Path $ReportFolder "$tenantName-$tenant-Report.html"
 }
}
$replace=$false
if([IO.File]::Exists($path)){
 if($partial){$path=Join-Path $OutputFolder "$tenantName-Report.html"}
 elseif((Get-Content -LiteralPath $path -TotalCount 2) -contains $marker){$replace=$true}
 else{throw "Unrecognized file at $path. Choose another -ReportFolder."}
}
# Publish only after the entire HTML file has been written.
$pending=Join-Path ([IO.Path]::GetDirectoryName($path)) "$([guid]::NewGuid()).tmp"
[IO.File]::WriteAllText($pending,$html)
if(!$IsWindows){[IO.File]::SetUnixFileMode($pending,[IO.UnixFileMode]'UserRead,UserWrite')}
[IO.File]::Move($pending,$path,$replace)
Save Summary ([ordered]@{Tenant=$tenant;Start=(Iso $start);End=(Iso $end);Coverage=$coverage;Status=$state;Threshold=$Threshold;MfaThreshold=$MfaThreshold;Minutes=$Minutes;Critical=$critical.Count;High=($high-$critical.Count);Links=$links;Office=$patterns})
$hashInputs=@(Get-ChildItem -LiteralPath $OutputFolder -File | ForEach-Object FullName)
if($path -notin $hashInputs){$hashInputs+=$path}
Get-FileHash -LiteralPath $hashInputs | ForEach-Object {"$($_.Hash)  $([IO.Path]::GetFileName($_.Path))"} | Set-Content -LiteralPath (Join-Path $OutputFolder SHA256.txt)
Write-Host "$state · $path"
if($partial){throw 'Check Data quality in the report.'}
