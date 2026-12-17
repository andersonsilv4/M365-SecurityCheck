#Requires -Version 7.4
[CmdletBinding()]
param(
 [ValidateRange(1,168)][int]$Hours=48,
 [datetimeoffset]$EndUtc=[datetimeoffset]::UtcNow,
 [string]$OutputFolder=(Join-Path $HOME ('GNR-'+[guid]::NewGuid().ToString('N'))),
 [ValidateRange(2,100)][int]$Threshold=5,
 [ValidateRange(1,120)][int]$Minutes=15,
 [string[]]$OfficeUPN,
 [switch]$FullExchange,
 [switch]$OfflineAsn,
 [switch]$OfflineGeo,
 [ValidateSet('All','Graph','Exchange')][string]$Stage='All'
)
$ErrorActionPreference='Stop'
$configPath=Join-Path $PSScriptRoot 'monitor.local.json'
$config=if(Test-Path -LiteralPath $configPath){
 Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
}
$tenant=$null
$admin=$null
$original=@($config.original | Where-Object {$_})
$expanded=@($config.expanded | Where-Object {$_})
$sessions=@($config.sessions | Where-Object {$_})
$end=$EndUtc.UtcDateTime
$start=$end.AddHours(-$Hours)
function Iso([datetime]$time){$time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')}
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
 if($state -ne 'OK'){Write-Warning "Verifique acesso e limites de $name"}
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
if($Stage -ne 'All' -and !(Test-Path -LiteralPath $OutputFolder -PathType Container)){throw 'Execute sem -Stage para criar o relatório.'}
if($Stage -eq 'Graph'){
 Import-Module Microsoft.Graph.Authentication
 $options=@{}
 if($config.tenant){$options.TenantId=([guid]$config.tenant).ToString()}
 $scopes=@('AuditLog.Read.All')
 if(!$FullExchange){$scopes+='AuditLogsQuery-Exchange.Read.All'}
 Write-Host 'Microsoft Graph — entre com a conta administrativa do cliente.'
 Connect-MgGraph @options -Scopes $scopes -ContextScope Process -NoWelcome -UseDeviceAuthentication
 $context=Get-MgContext
 $tenant=([guid]$context.TenantId).ToString()
 $admin=[string]$context.Account
 if($tenant -eq [guid]::Empty.ToString() -or [string]::IsNullOrWhiteSpace($admin)){throw 'Identidade Graph indisponível'}
 if(($options.TenantId -and $tenant -ne $options.TenantId) -or ($config.admin -and $admin -ne $config.admin)){
  throw 'A identidade Graph diverge de monitor.local.json. Coleta interrompida.'
 }
 Write-Host "Graph · $admin · tenant $tenant"
 if(!(Test-Path -LiteralPath $configPath)){
  [ordered]@{tenant=$tenant;admin=$admin;original=@();expanded=@();sessions=@()} |
   ConvertTo-Json | Out-File -LiteralPath $configPath -NoClobber
 }
 Save Identity ([ordered]@{Tenant=$tenant;Account=$admin})
 foreach($type in 'interactiveUser','nonInteractiveUser','baseline'){
  Collect $type {
   $range="createdDateTime ge $(Iso $start) and createdDateTime le $(Iso $end)"
   $kind=$type
   if($type -eq 'baseline'){
    $range="createdDateTime ge $(Iso $start.AddDays(-7)) and createdDateTime lt $(Iso $start)"
    $kind='interactiveUser'
   }
   GraphRows beta/auditLogs/signIns "($range) and signInEventTypes/any(t: t eq '$kind')" |
    Select-Object id,createdDateTime,userPrincipalName,userId,ipAddress,autonomousSystemNumber,location,appDisplayName,appId,resourceDisplayName,clientAppUsed,isInteractive,status,correlationId,sessionId,deviceDetail,authenticationRequirement,authenticationDetails,conditionalAccessStatus,riskLevelDuringSignIn,riskLevelAggregated,riskState,riskEventTypes_v2,riskEventTypesV2,incomingTokenType
  }
 }
 Collect Directory {
  GraphRows v1.0/auditLogs/directoryAudits "activityDateTime ge $(Iso $start) and activityDateTime le $(Iso $end)" |
   Where-Object activityDisplayName -Match 'security info|authentication method|consent|permission grant|app role assignment|service principal|application|role|password|revoke|policy|credential' |
   ForEach-Object {
    [pscustomobject]@{Id=$_.id;UTC=$_.activityDateTime;Activity=$_.activityDisplayName;Result=$_.result
     Actor=$_.initiatedBy.user.userPrincipalName;App=$_.initiatedBy.app.displayName;IP=$_.initiatedBy.user.ipAddress
     Target=($_.targetResources | ForEach-Object {$_.userPrincipalName ?? $_.displayName}) -join ', '}
   }
 }
 if(!$FullExchange){
  Collect MailAudit {
   Write-Host 'Consultando a auditoria do Exchange via Microsoft Purview...'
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
 if(!$identity.Tenant -or !$identity.Account){throw 'Identidade Graph ausente'}
 Write-Host "2/2 · Exchange Online — entre com $($identity.Account)."
 Connect-ExchangeOnline -Device -ShowBanner:$false
 $connections=@(Get-ConnectionInformation)
 if($connections.Count -ne 1 -or $connections[0].TenantID -ne $identity.Tenant -or
    $connections[0].UserPrincipalName -ne $identity.Account){
  throw 'Conta ou tenant do Exchange diferente do Graph ou indisponível. Consultas do Exchange canceladas.'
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
     if($scope -ne 'Internal'){[pscustomobject]@{Mailbox=$m.PrimarySmtpAddress;Destination=$dest;Scope=$scope}}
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
     foreach($dest in @($_.ForwardTo)+@($_.RedirectTo)+@($_.ForwardAsAttachmentTo)){
      if($null -eq $dest){continue}
      $kind=DestinationScope $dest
      if($kind -eq 'External'){$scope=$kind;break}
      if($kind -eq 'Unverified'){$scope=$kind}
     }
     if($scope -eq 'Internal'){[pscustomobject]@{Scope=$scope}}
     else {[pscustomobject]@{Scope=$scope;Mailbox=$m.PrimarySmtpAddress;Name=$_.Name;Description=$_.Description}}
    }
   } catch {$failed++; Write-Warning "Regras indisponíveis para $($m.PrimarySmtpAddress)"}
  }
  if($failed){throw 'Incomplete rules'}
 }
 Save Exchange $coverage
 Disconnect-ExchangeOnline -Confirm:$false
 return
}
$OutputFolder=(New-Item -ItemType Directory -Path $OutputFolder).FullName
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
  $tenant=$identity.Tenant
  $admin=$identity.Account
  if(!$FullExchange){break}
 }
 $extra=@()
 if($FullExchange){$extra+="-FullExchange"}
 & $exe -NoProfile -File $PSCommandPath -Stage $part -Hours $Hours -EndUtc $end.ToString('o') -OutputFolder $OutputFolder @extra
 if($LASTEXITCODE -ne 0){$partial=$true; $coverage[$part]="FAILED ($LASTEXITCODE)"}
 foreach($p in (ReadData $part).PSObject.Properties){
  if(!$p.Name){continue}
  $coverage[$p.Name]="$($p.Value.Status) · $($p.Value.Count)"
  if($p.Value.Status -ne 'OK'){$partial=$true}
 }
}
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
  $result=if($null -eq $code){'Unknown'}elseif($code -eq 0){'Success'}elseif($code -in 50076,50079,50158,50074){'Challenge'}else{'Failed'}
  [pscustomobject]@{Time=([datetimeoffset]$s.createdDateTime).UtcDateTime;User=[string]$s.userPrincipalName;IP=$s.ipAddress
   Result=$result;Code=$code;App=$s.appDisplayName;Type=$kind;Source=$s;Reasons=@();Priority=3}
 }
} ) | Sort-Object Time
$events=@($events)
function Flag($event,$level,$reason){
 $event.Priority=[math]::Min([int]$event.Priority,[int]$level)
 $event.Reasons+=$reason
}
$lastRisk=@{}
$bySession=@{}
$failures=@{}
$spray=@{}
$office=@{}
foreach($e in $events){
 $s=$e.Source
 $u=$e.User
 $ok=$e.Result -eq 'Success'
 $level=$ok ? 1 : 2
 if($s.sessionId -in $sessions){Flag $e $level 'Session matches a previous incident'}
 if($e.IP -in $original){Flag $e $level 'IP matches a previous incident'}
 elseif($e.IP -in $expanded){Flag $e 2 'Previously associated IP, possibly shared'}
 $risk=@(@($s.riskEventTypes_v2)+@($s.riskEventTypesV2) | Where-Object {$_ -and $_ -notin 'none','hidden','unknownFutureValue'})
 if($risk.Count -or $s.riskLevelDuringSignIn -in 'medium','high' -or $s.riskLevelAggregated -in 'medium','high' -or $s.riskState -in 'atRisk','confirmedCompromised'){
  Flag $e $level "Microsoft reported risk $($s.riskState) $($risk -join ', ')"
 }
 if($e.Code -in 50053,53003){Flag $e 2 "Microsoft blocked this attempt."}
 if($e.Code -eq 500121){Flag $e 2 'Check for an unexpected verification request.'}
 if(!$u){continue}
 if($ok -and $e.IP -and $spray[$e.IP]){
  $recentUsers=@($spray[$e.IP].Values | Where-Object {$_ -ge $e.Time.AddMinutes(-$Minutes)})
  if($recentUsers.Count -ge $Threshold){Flag $e 1 'Sign-in from a network that tried multiple accounts'}
 }
 if($ok -and $e.Type -eq 'interactiveUser' -and $coverage.baseline -like 'OK*' -and $history[$u]){
  $country=$s.location.countryOrRegion
  $device=$s.deviceDetail.deviceId
  if($country -and $device -and !$known["$u|$country"] -and !$known["$u|$device"]){
   Flag $e 2 'Both country and device are new for this account over seven days. Check travel and VPN use.'
  }elseif($e.IP -and !$known["$u|$($e.IP)"]){
   Flag $e 3 'New IP only. Network changes are common.'
  }
 }
 if(!$failures[$u]){$failures[$u]=[Collections.Generic.Queue[object]]::new()}
 $q=$failures[$u]
 $cut=$e.Time.AddMinutes(-$Minutes)
 while($q.Count -and $q.Peek().Time -lt $cut){$null=$q.Dequeue()}
 if($e.Code -in 50126,50053,500121){
  $q.Enqueue($e)
  if($q.Count -eq $Threshold){Flag $e 2 "$Threshold password, lockout or MFA failures in $Minutes min"}
  if($e.IP -and $e.Code -eq 50126){
   if(!$spray[$e.IP]){$spray[$e.IP]=@{}}
   $users=$spray[$e.IP]
   foreach($key in @($users.Keys)){if($users[$key] -lt $cut){$users.Remove($key)}}
   $users[$u]=$e.Time
   if($users.Count -ge $Threshold){Flag $e 2 "One network tried passwords across · $($users.Count) accounts in $Minutes min"}
  }
 }
 if($ok){
  if($q.Count -ge $Threshold){
   $sameDevice=$s.deviceDetail.deviceId -and $known["$u|$($s.deviceDetail.deviceId)"]
   $sameSource=$e.IP -and $known["$u|$($e.IP)"]
   $familiar=($sameDevice -or $sameSource) -and $coverage.baseline -like 'OK*'
   $severity=if($familiar -or $e.Type -ne 'interactiveUser'){2}else{1}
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
 [pscustomobject]@{Account=$a.Actor;LoginUTC=(Iso $match.Time);Reason=$match.Reasons -join ' / ';Evidence=$basis;Action=$action;Result=$a.Result;ActionUTC=(Iso $when);Mailbox=$a.Owner;ID=$a.Id}
})
$alerts=@($events | Where-Object Priority -lt 3 | Sort-Object Priority,@{Expression='Time';Descending=$true})
$high=@($alerts | Where-Object Priority -eq 1).Count
$success=@($events | Where-Object Result -eq Success).Count
$unknown=@($events | Where-Object Result -eq Unknown).Count
function EncodeHtml($value){[Net.WebUtility]::HtmlEncode([string]$value)}
function Table($title,$rows){
 $rows=@($rows | Where-Object {$null -ne $_})
 $html="<h2>$(EncodeHtml $title) <small>$($rows.Count)</small></h2>"
 if(!$rows.Count){return "$html<p>No matching records in the available data.</p>"}
 $html+'<div class="scroll">'+(($rows | ConvertTo-Html -Fragment) -join [Environment]::NewLine)+'</div>'
}
function ExplainCode($code){
 switch([string]$code){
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
# Network operators change. Local labels avoid sending staff IPs to lookup services.
$providers=@{'7992'='Cogeco Connexion Inc.';'852'='TELUS';'5769'='Videotron';'812'='Rogers';'577'='Bell Canada';'6327'='Shaw';'855'='Bell Aliant'}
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
$geoCache=@{}
$geoState=@{Paused=$false;Calls=0}
if(!$OfflineGeo){Write-Host 'Geolocalização pública via DB-IP · use -OfflineGeo para não enviar IPs.'}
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
 if($geoState.Paused -or $geoState.Calls -ge 100){return 'Lookup limit reached'}
 $geoState.Calls++
 $geoCache[$key]='Unavailable'
 try{
  $result=Invoke-RestMethod -Uri "https://api.db-ip.com/v2/free/$key" -TimeoutSec 4 -MaximumRedirection 0 -ErrorAction Stop
  if($result.errorCode -eq 'OVER_QUERY_LIMIT'){$geoState.Paused=$true}
  if($result.ipAddress -and $ip.Equals([ipaddress]$result.ipAddress)){
   $parts=@($result.city,$result.stateProv,$result.countryCode) | Where-Object {$_ -is [string] -and $_.Trim() -and $_.Length -le 120}
   if($parts){$geoCache[$key]=$parts -join ', '}
  }
 }catch{
  if([int]$_.Exception.Response.StatusCode -in 403,429){$geoState.Paused=$true}
 }
 return $geoCache[$key]
}
function AccessRows($items){
 foreach($e in $items){
  $s=$e.Source
  $asn=[string]$s.autonomousSystemNumber
  $provider=ResolveOperator $asn
  $shared=if($e.IP -and $staffIPs[$e.IP]){$staffIPs[$e.IP].Count}
  $network=if(!$asn -or $asn -eq '0'){'Unknown'}elseif($provider){"$provider (AS$asn)"}else{"AS$asn (operator unknown)"}
  $place=(@($s.location.city,$s.location.state,$s.location.countryOrRegion) | Where-Object {$_}) -join ', '
  $what=if($e.Reasons.Count){$e.Reasons -join ' / '}else{ExplainCode $e.Code}
  if($e.Reasons.Count -and $e.Result -ne 'Success'){$what+=" $(ExplainCode $e.Code)"}
  [pscustomobject]@{Account=$e.User;UTC=(Iso $e.Time);Outcome=$e.Result;Explanation=$what;Application=$e.App
   Location=($place ? $place : 'Unknown')
   'Location source'=($place ? 'Microsoft 365 (Entra ID)' : 'Unavailable in Entra ID')
   'Public location (DB-IP)'=(PublicLocation $e.IP)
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
$staffChanges=@($directory | Where-Object {$_.Actor -notin $admins -and $_.Activity -match 'consent|permission grant|role member|credential|authentication method|security info|policy'})
$staffRules=@($rules | Where-Object {$_.Scope -ne 'Internal' -and $_.Mailbox -notin $admins})
$forward=@(ReadData Forwarding)
$adminRules=@($rules | Where-Object {$_.Mailbox -in $admins -and $_.Scope -ne 'Internal'})
$state=$partial ? 'INCOMPLETE DATA' : 'SEARCHES COMPLETED'
$color=$partial ? '#ffb75e' : '#71e6ca'
$headline=if($priority.Count){'Verify successful sign-ins with staff now'}elseif($partial){'Resolve missing data before drawing conclusions'}elseif(!$events.Count){'No sign-in data returned'}elseif($review.Count){'Review unusual activity with staff'}else{'No high-priority staff sign-ins detected'}
$missing=($coverage.Keys | Where-Object {$coverage[$_] -notlike 'OK*'}) -join ', '
$warning=if($partial){"<article>Missing or incomplete sources · $(EncodeHtml $missing). Check permissions and retry. Results below may be incomplete. If MailAudit failed, check Purview audit roles and the AuditLogsQuery-Exchange.Read.All permission or use -FullExchange.</article>"}
$mode=if($FullExchange -and $coverage.Rules -like 'OK*' -and $coverage.Mailboxes -like 'OK*'){"$internal internal rules counted. Current mailbox settings checked where available."}elseif($FullExchange){'Current mailbox settings could not be fully verified.'}else{'Exchange audit history only. Run with -FullExchange to inspect current forwarding and inbox rules.'}
$networkEvents=@($events | Where-Object {$_.User -notin $admins -and $_.Result -eq 'Success'} | Group-Object User,IP | ForEach-Object {$_.Group[-1]} | Sort-Object User,Time)
$html=@"
<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Microsoft 365 access review</title>
<style>
body{margin:0;background:#f1f5fa;color:#162f45;font:15px/1.5 system-ui}header,main{padding:26px 5%}header{background:#102d45;color:white}h1{margin:8px 0}b{color:$color;letter-spacing:1px}section{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:12px}article,.scroll,details{background:white;border-radius:10px;padding:14px;box-shadow:0 2px 5px #17334a12}strong{display:block;font-size:32px}article:first-child{border-top:4px solid #cd4651}h2{font-size:19px;margin:26px 0 8px}small{background:#dce7f2;border-radius:20px;padding:2px 10px}.scroll{overflow:auto;max-height:480px;padding:0}table{border-collapse:collapse;width:100%;font-size:13px}td,th{padding:10px;text-align:left;min-width:80px;max-width:340px;overflow-wrap:anywhere}th{position:sticky;top:0;background:#234660;color:white}tr:nth-child(odd){background:#f6f9fc}details{margin:16px 0;min-width:0}summary{cursor:pointer;font-weight:bold}p{color:#445d73}@media print{.scroll{max-height:none;overflow:visible}table{font-size:8px}td,th{min-width:0;padding:2px}}
td:nth-child(4){min-width:230px}article:first-child{border-color:#247c89}article{border-left:4px solid #db9b3f}summary{color:#164765}
</style><header><b>$state</b> &nbsp; / &nbsp; MICROSOFT 365
<h1>$headline</h1>$(Iso $start) → $(Iso $end) · UTC</header><main>
$warning
<section><article><strong>$($priority.Count)</strong>Staff sign-ins to verify</article><article><strong>$($review.Count)</strong>Other staff events to review</article><article><strong>$($staffLinks.Count)</strong>Follow-up actions</article></section>
<p>Check the time, app and device with the employee through a trusted channel. If they deny access, escalate to security and preserve the event IDs. These signals alone cannot establish who signed in.</p>
$(if($priority.Count){Table 'Successful sign-ins to verify' (AccessRows $priority)})
$(if($staffLinks.Count){"<p>Check the message trace and audit ID. A shared session strengthens the link. Timing alone cannot identify the sender or prove delivery.</p>"; Table 'Actions within two hours of a high-priority sign-in' $staffLinks})
$(if($review.Count){Table 'Other staff events · check the outcome before escalating' (AccessRows $review)})
<h2>Mail protection</h2><p>$mode</p>
$(if($FullExchange){
 Table 'External destinations' (@($staffRules | Where-Object Scope -eq External))
 if($staffRules.Scope -contains 'Unverified'){'<p>Some names could not be matched to a unique mailbox. Check aliases, contacts and group membership before treating them as external.</p>';Table 'Recipients to confirm' ($staffRules | Where-Object Scope -eq Unverified)}
 if($forward.Count){Table 'Mailbox forwarding to check' ($forward | Where-Object Mailbox -NotIn $admins)}
})
$(if($officeRows.Count){"<h2>Office sign-in help</h2><p>One prompt can trigger several automatic retries. These are requests recorded by Microsoft. They cannot establish how often someone typed a password, which Office program asked, or whether activation failed.</p>";Table 'Repeated requests' $officeRows})
<details><summary>Staff networks · latest successful access per account and IP</summary><p>Only the latest success per account and IP is shown, ordered by account and UTC. Background activity can occur without typing a password. A shared IP can indicate an office gateway or a carrier. Location is the Microsoft Entra estimate at sign-in. DB-IP estimates are retrieved at report time. Manual notes are shown separately. Different cities for one IP do not establish travel or physical presence. Mobile networks, corporate gateways and VPNs can appear far away. Network names are estimates based on the routing network number. A new IP alone does not trigger an alert.</p>$(Table 'Network history' (AccessRows $networkEvents))</details>
<details><summary>Directory changes · staff and applications</summary><p>Confirm permission grants and changes to authentication methods against approved requests.</p>$(Table 'Changes to verify' $staffChanges)</details>
<details><summary>Administrators · $($adminAlerts.Count) sign-in signals</summary><p>Routine administrator operations are omitted. Review unexpected account access or permission changes.</p>
$(Table 'Administrator sign-ins' (AccessRows $adminAlerts))
$(if($adminLinks.Count){Table 'Follow-up actions' $adminLinks})
$(if($adminRules.Count){Table 'Administrator rules' $adminRules})
$(Table 'Administrator forwarding' ($forward | Where-Object Mailbox -In $admins))
$(Table 'Sensitive directory activity' ($directory | Where-Object {$_.Actor -in $admins -and $_.Activity -match 'consent|credential|role member|permission grant|policy'}))</details>
<details><summary>Technical details and data limitations</summary><p>Retention, permissions, licensing and reporting delays affect results. Empty data cannot rule out compromise. Blank fields were unavailable. See the local JSON evidence for raw identifiers and authentication steps.</p>
$(Table 'Sources' $(foreach($k in $coverage.Keys){[pscustomobject]@{Source=$k;Status=$coverage[$k]}}))</details>
<p>Public IP estimates · <a href="https://db-ip.com/" rel="noreferrer">IP Geolocation by DB-IP</a> · $($geoState.Calls) requests. Estimates do not affect risk ratings.</p>
</main></html>
"@
$path=Join-Path $OutputFolder Report.html
Set-Content -LiteralPath $path -Value $html
Save Summary ([ordered]@{Tenant=$tenant;Start=(Iso $start);End=(Iso $end);Coverage=$coverage;Status=$state;Threshold=$Threshold;Minutes=$Minutes;High=$high;Links=$links;Office=$patterns})
Get-ChildItem -LiteralPath $OutputFolder -File | Get-FileHash | ForEach-Object {"$($_.Hash)  $([IO.Path]::GetFileName($_.Path))"} | Set-Content -LiteralPath (Join-Path $OutputFolder SHA256.txt)
Write-Host "$state · $path"
if($partial){throw 'Consulte a cobertura no relatório.'}
