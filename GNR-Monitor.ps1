#Requires -Version 7.4
[CmdletBinding()]
param(
 [ValidateRange(1,168)][int]$Hours=48,
 [datetimeoffset]$EndUtc=[datetimeoffset]::UtcNow,
 [string]$OutputFolder=(Join-Path $HOME ('GNR-'+[guid]::NewGuid().ToString('N'))),
 [ValidateRange(2,100)][int]$Threshold=5,
 [ValidateRange(1,120)][int]$Minutes=15,
 [string[]]$OfficeUPN,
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
  $state="INCOMPLETO ($($_.Exception.GetType().Name) $($_.Exception.Response.StatusCode))"
  Write-Warning "$name - $state"
 }
 if($state -ne 'OK'){Write-Warning "Verifique acesso e limites de $name"}
 $coverage[$name]=[ordered]@{Status=$state;Count=$records.Count}
 Save $name $records
}
function GraphRows($path,$filter){
 $uri='https://graph.microsoft.com/'+$path+'?$filter='+[uri]::EscapeDataString($filter)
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
 Write-Host '1/2 · Microsoft Graph — entre com a conta administrativa do cliente.'
 Connect-MgGraph @options -Scopes AuditLog.Read.All -ContextScope Process -NoWelcome -UseDeviceAuthentication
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
    Select-Object id,createdDateTime,userPrincipalName,userId,ipAddress,location,appDisplayName,appId,resourceDisplayName,clientAppUsed,isInteractive,status,correlationId,sessionId,deviceDetail,authenticationRequirement,authenticationDetails,conditionalAccessStatus,riskLevelDuringSignIn,riskLevelAggregated,riskState,riskEventTypes_v2,riskEventTypesV2,incomingTokenType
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
 Collect Rules {
  $failed=0
  foreach($m in (Get-Content -Raw -LiteralPath (Join-Path $OutputFolder Mailboxes.json) | ConvertFrom-Json)){
   if(!$m.PrimarySmtpAddress){$failed++;continue}
   if($m.RecipientTypeDetails -notin 'UserMailbox','SharedMailbox'){continue}
   try {
    Get-InboxRule -Mailbox ([string]$m.PrimarySmtpAddress) -IncludeHidden | Where-Object {
     $_.Enabled -and ($_.ForwardTo -or $_.RedirectTo -or $_.ForwardAsAttachmentTo -or $_.DeleteMessage -or $_.MarkAsRead -or $_.MoveToFolder)
    } | ForEach-Object {
     $scope="Interna"
     foreach($dest in @($_.ForwardTo)+@($_.RedirectTo)+@($_.ForwardAsAttachmentTo)){
      if($null -eq $dest){continue}
      $addresses=[regex]::Matches([string]$dest,"@([a-zA-Z0-9.-]+)")
      if(!$addresses.Count){$scope="Indeterminada"}
      foreach($address in $addresses){if($address.Groups[1].Value -notin $domains){$scope="Externa";break}}
      if($scope -eq "Externa"){break}
     }
     if($scope -eq "Interna"){[pscustomobject]@{Scope=$scope}}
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
   $coverage.Exchange='Ignorado por falta de identificação no Graph'
   break
  }
  $tenant=$identity.Tenant
  $admin=$identity.Account
 }
 & $exe -NoProfile -File $PSCommandPath -Stage $part -Hours $Hours -EndUtc $end.ToString('o') -OutputFolder $OutputFolder
 if($LASTEXITCODE -ne 0){$partial=$true; $coverage[$part]="FALHA ($LASTEXITCODE)"}
 foreach($p in (ReadData $part).PSObject.Properties){
  if(!$p.Name){continue}
  $coverage[$p.Name]="$($p.Value.Status) · $($p.Value.Count)"
  if($p.Value.Status -ne 'OK'){$partial=$true}
 }
}
$known=@{}
foreach($s in (ReadData baseline)){
 if($s.status.errorCode -eq 0 -and $s.userPrincipalName){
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
  $result=if($null -eq $code){'Indeterminado'}elseif($code -eq 0){'Sucesso'}elseif($code -in 50076,50079,50158,50074){'Desafio'}else{'Sem sucesso'}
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
 $ok=$e.Result -eq 'Sucesso'
 $level=$ok ? 1 : 2
 if($s.sessionId -in $sessions){Flag $e $level 'Sessão do incidente'}
 if($e.IP -in $original){Flag $e $level 'IP do incidente'}
 elseif($e.IP -in $expanded){Flag $e 2 'IP histórico compartilhável'}
 $risk=@(@($s.riskEventTypes_v2)+@($s.riskEventTypesV2) | Where-Object {$_ -and $_ -notin 'none','hidden','unknownFutureValue'})
 if($risk.Count -or $s.riskLevelDuringSignIn -in 'medium','high' -or $s.riskLevelAggregated -in 'medium','high' -or $s.riskState -in 'atRisk','confirmedCompromised'){
  Flag $e $level "Risco Entra $($s.riskState) $($risk -join ', ')"
 }
 if($e.Code -in 50053,500121,53003){Flag $e 2 "Bloqueio ou falha de autenticação ($($e.Code))"}
 if(!$u){continue}
 if($ok -and $e.IP -and $spray[$e.IP]){
  $recentUsers=@($spray[$e.IP].Values | Where-Object {$_ -ge $e.Time.AddMinutes(-$Minutes)})
  if($recentUsers.Count -ge $Threshold){Flag $e 1 'Sucesso na origem de tentativas contra várias contas'}
 }
 if($ok -and $e.Type -eq 'interactiveUser' -and $coverage.baseline -like 'OK*' -and $known.Count){
  $values=@{IP=$e.IP;País=$s.location.countryOrRegion;Dispositivo=$s.deviceDetail.deviceId}
  foreach($k in $values.Keys){
   if($values[$k] -and !$known["$u|$($values[$k])"]){Flag $e 2 "$k ausente no histórico de 7 dias"}
  }
 }
 if(!$failures[$u]){$failures[$u]=[Collections.Generic.Queue[object]]::new()}
 $q=$failures[$u]
 $cut=$e.Time.AddMinutes(-$Minutes)
 while($q.Count -and $q.Peek().Time -lt $cut){$null=$q.Dequeue()}
 if($e.Code -in 50126,50053,500121){
  $q.Enqueue($e)
  if($q.Count -eq $Threshold){Flag $e 2 "$Threshold falhas de credencial, bloqueio ou MFA em $Minutes min"}
  if($e.IP -and $e.Code -eq 50126){
   if(!$spray[$e.IP]){$spray[$e.IP]=@{}}
   $users=$spray[$e.IP]
   foreach($key in @($users.Keys)){if($users[$key] -lt $cut){$users.Remove($key)}}
   $users[$u]=$e.Time
   if($users.Count -ge $Threshold){Flag $e 2 "Possível password spray · $($users.Count) contas em $Minutes min"}
  }
 }
 if($ok){
  if($q.Count -ge $Threshold){Flag $e 1 "Sucesso após $($q.Count) falhas na conta em $Minutes min"; $q.Clear()}
  if($s.sessionId -and $e.Priority -le 2){
   $index="$u|$($s.sessionId)"
   if(!$bySession[$index]){$bySession[$index]=[Collections.Generic.List[object]]::new()}
   $bySession[$index].Add($e)
  }
  if($e.Priority -eq 1){
   if(!$lastRisk[$u]){$lastRisk[$u]=[Collections.Generic.List[object]]::new()}
   $lastRisk[$u].Add($e)
  }
 }
 if($u -ne $admin -and (!$OfficeUPN -or $u -in $OfficeUPN) -and $e.App -match 'Office|Word|Authentication Broker|Microsoft 365'){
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
  if($e.Result -eq 'Sucesso'){
   if($peak -ge $Threshold -and !$after -and $e.Time -gt $hit.Time){$after=$e}
   continue
  }
  if($e.Result -eq 'Indeterminado'){continue}
  $queue.Enqueue($e)
  while($queue.Peek().Time -lt $e.Time.AddMinutes(-$Minutes)){$null=$queue.Dequeue()}
  if($queue.Count -gt $peak){$peak=$queue.Count;$hit=$e;$after=$null;$codes=($queue | ForEach-Object Code) -join ', '}
 }
 if($peak -ge $Threshold){
  [pscustomobject]@{Conta=$hit.User;App=$hit.App;Recurso=$hit.Source.resourceDisplayName;Dispositivo=$hit.Source.deviceDetail.deviceId;Tipo=$hit.Type;Pico=$peak;UTC=(Iso $hit.Time);Códigos=$codes;SucessoUTC=$(if($after){Iso $after.Time});CA=$after.Source.conditionalAccessStatus;Requisito=$after.Source.authenticationRequirement}
 }
})
$rules=@(ReadData Rules)
$internal=@($rules | Where-Object Scope -eq Interna).Count
$changes=@(ReadData Changes)
$sends=@(ReadData Sends)
$links=@(foreach($a in ($sends+$changes)){
 if(!$a.Actor){continue}
 $match=$null
 $basis='Sessão Entra e ator'
 $candidates=$bySession["$($a.Actor)|$($a.Session)"]
 if(!$a.Session){$candidates=$lastRisk[$a.Actor];$basis='Somente conta e horário'}
 $when=([datetimeoffset]$a.UTC).UtcDateTime
 for($j=$candidates.Count-1;$j -ge 0;$j--){
  $candidate=$candidates[$j]
  if($candidate.Time -gt $when){continue}
  if(($when-$candidate.Time).TotalHours -le 2){$match=$candidate}
  break
 }
 if(!$match){continue}
 [pscustomobject]@{Conta=$a.Actor;LoginUTC=(Iso $match.Time);IP=$match.IP;Vínculo=$basis;Ação=$a.Operation;Resultado=$a.Result;UTC=$a.UTC;Caixa=$a.Owner;ID=$a.Id}
})
$alerts=@($events | Where-Object Priority -lt 3 | Sort-Object Priority,@{Expression='Time';Descending=$true})
$high=@($alerts | Where-Object Priority -eq 1).Count
$success=@($events | Where-Object Result -eq Sucesso).Count
$unknown=@($events | Where-Object Result -eq Indeterminado).Count
function EncodeHtml($value){[Net.WebUtility]::HtmlEncode([string]$value)}
function Table($title,$rows){
 $rows=@($rows | Where-Object {$null -ne $_})
 $html="<h2>$(EncodeHtml $title) <small>$($rows.Count)</small></h2>"
 if(!$rows.Count){return "$html<p>Nenhum registro disponível. Confira a cobertura.</p>"}
 $html+'<div class="scroll">'+(($rows | ConvertTo-Html -Fragment) -join [Environment]::NewLine)+'</div>'
}
function SignTable($items){
 foreach($e in $items){
  $s=$e.Source
  [pscustomobject]@{UTC=(Iso $e.Time);Conta=$e.User;Resultado=$e.Result;Código=$e.Code;Motivo=$e.Reasons -join ' • ';IP=$e.IP;País=$s.location.countryOrRegion;App=$e.App;Tipo=$e.Type;CA=$s.conditionalAccessStatus;Requisito=$s.authenticationRequirement;Falha=$s.status.failureReason;ID=$s.id}
 }
}
$state=$partial ? 'COLETA INCOMPLETA' : 'CONSULTAS CONCLUÍDAS'
$color=$partial ? '#ffb75e' : '#71e6ca'
$html=@"
<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>GNR • Segurança Microsoft 365</title>
<style>
body{margin:0;background:#f1f5fa;color:#162f45;font:15px/1.5 system-ui}header,main{padding:26px 5%}header{background:#102d45;color:white}h1{margin:8px 0}b{color:$color;letter-spacing:1px}section{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:12px}article,.scroll,details{background:white;border-radius:10px;padding:14px;box-shadow:0 2px 5px #17334a12}strong{display:block;font-size:32px}article:first-child{border-top:4px solid #cd4651}h2{font-size:19px;margin:26px 0 8px}small{background:#dce7f2;border-radius:20px;padding:2px 10px}.scroll{overflow:auto;max-height:480px;padding:0}table{border-collapse:collapse;width:100%;font-size:13px}td,th{padding:10px;text-align:left;min-width:80px;max-width:340px;overflow-wrap:anywhere}th{position:sticky;top:0;background:#234660;color:white}tr:nth-child(odd){background:#f6f9fc}details{margin:16px 0;min-width:0}summary{cursor:pointer;font-weight:bold}p{color:#445d73}@media print{.scroll{max-height:none;overflow:visible}table{font-size:8px}td,th{min-width:0;padding:2px}}
</style><header><b>$state</b> &nbsp; / &nbsp; GNR · MICROSOFT 365
<h1>Investigação de acessos</h1>$(Iso $start) → $(Iso $end) · UTC</header><main>
<section><article><strong>$high</strong>Prioridade alta</article><article><strong>$success</strong>Sucessos</article><article><strong>$($events.Count-$success-$unknown)</strong>Falhas e desafios</article><article><strong>$unknown</strong>Indeterminados</article><article><strong>$($sends.Count)</strong>Eventos de envio</article><article><strong>$internal</strong>Regras internas</article></section>
<p>Alta prioridade inclui sucesso após falhas, risco Entra ou indicador do incidente. Confirme dispositivo, sessão e ações com o titular. Uma falha pode ser legítima. Um requisito de MFA não comprova um novo desafio.</p>
$(Table 'Cobertura das consultas' $(foreach($k in $coverage.Keys){[pscustomobject]@{Fonte=$k;Estado=$coverage[$k]}}))
<p>Totais observados dependem de licença, retenção, auditoria e atraso de ingestão. Campos em branco estão indisponíveis. Zero eventos não exclui comprometimento.</p>
$(Table 'Prioridade alta' (SignTable ($alerts | Where-Object Priority -eq 1)))
$(Table 'Atividade até 2 horas após acesso sinalizado' $links)
<p>Coincidência de conta e horário é um indício fraco. Valide o ID no Purview e a entrega no rastreamento de mensagens.</p>
$(Table 'Regras externas ou com destino incerto' ($rules | Where-Object Scope -ne Interna))
$(Table 'Encaminhamento da caixa' ((ReadData Mailboxes) | Where-Object {$_.ForwardingAddress -or $_.ForwardingSmtpAddress}))
$(Table 'Alterações no diretório' (ReadData Directory))
<p>Operações de regras de caixa na auditoria · $(@($changes | Where-Object Operation -match 'InboxRule').Count). Regras internas aparecem apenas na contagem.</p>
$(Table 'Exchange • operações administrativas' ($changes | Where-Object Operation -notmatch 'InboxRule' | Select-Object UTC,Actor,Operation,Result,IP,Id))
<details><summary>Outros sinais para revisão · $($alerts.Count-$high)</summary>$(Table 'Contexto e tentativas' (SignTable ($alerts | Where-Object Priority -eq 2)))</details>
<details><summary>Envios por ator</summary>$(Table 'Operações auditadas' ($sends | Group-Object Actor,Operation,Result | Sort-Object Count -Descending | Select-Object Count,Name))</details>
<details><summary>Office • diagnóstico operacional</summary><p>$Threshold falhas ou desafios em $Minutes min. Dispositivos sem ID podem se misturar. O aplicativo compartilhado não identifica o Word. Sucesso posterior não comprova resolução.</p>$(Table 'Repetições' $patterns)</details>
<details><summary>Todos os acessos · $($events.Count)</summary>$(Table 'Linha do tempo' (SignTable $events))</details>
</main></html>
"@
$path=Join-Path $OutputFolder Report.html
Set-Content -LiteralPath $path -Value $html
Save Summary ([ordered]@{Tenant=$tenant;Start=(Iso $start);End=(Iso $end);Coverage=$coverage;Status=$state;Threshold=$Threshold;Minutes=$Minutes;High=$high;Links=$links;Office=$patterns})
Get-ChildItem -LiteralPath $OutputFolder -File | Get-FileHash | ForEach-Object {"$($_.Hash)  $([IO.Path]::GetFileName($_.Path))"} | Set-Content -LiteralPath (Join-Path $OutputFolder SHA256.txt)
Write-Host "$state · $path"
if($partial){throw 'Consulte a cobertura no relatório.'}
