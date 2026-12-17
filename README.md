# GNR Monitor · Microsoft 365

Execute no **PowerShell 7.4 ou mais recente** em Windows, Linux ou macOS com suporte aos módulos Microsoft. Use uma pasta privada e uma sessão interativa. Na primeira autenticação, o script identifica a conta e o tenant pelo Graph e grava ambos em monitor.local.json para validar as próximas execuções. Uma configuração anterior continua válida. Para trocar de cliente, use outra pasta de projeto com configuração separada. O arquivo monitor.local.json fica fora do Git. Para reaproveitar indicadores antigos, adicione os IPs originais em original, IPs correlacionados em expanded e IDs de sessão em sessions, como listas de strings JSON. As listas começam vazias. Não publique esses dados.

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Repository PSGallery
Install-Module ExchangeOnlineManagement -Scope CurrentUser -MinimumVersion 3.7.2 -Repository PSGallery
./GNR-Monitor.ps1 -Hours 48
```

Use a conta administrativa do cliente nas duas autenticações por código de dispositivo. Use somente os códigos gerados no seu terminal, primeiro pelo Graph e depois pelo Exchange. Se o Graph não identificar a conta, o Exchange não será iniciado. Se a conta ou o tenant divergirem, as consultas do Exchange serão canceladas. O script não grava códigos nem tokens na configuração. Respeite as políticas do cliente. Não use como SYSTEM ou tarefa sem interação. As consultas são somente leitura. Os módulos rodam em processos separados. Use o modo padrão, pois Stage é interno.

O Graph precisa de AuditLog.Read.All delegado com consentimento administrativo e função de leitura de relatórios compatível. Verifique Entra P1/P2 para acesso aos logs e P2 para detalhes de risco. No Exchange, confira acesso a Search-UnifiedAuditLog (View-Only Audit Logs ou Audit Logs), Get-Mailbox, Get-InboxRule e Get-AcceptedDomain no escopo do tenant. Auditoria, eventos disponíveis e retenção variam com a licença e as configurações. O endpoint de sign-ins beta pode mudar.

## Leitura do painel

Abra Report.html no caminho indicado. Cada execução cria uma pasta nova no perfil do usuário. Use Ctrl+F após expandir as seções. Guarde os JSON e SHA256.txt juntos em armazenamento restrito. São evidências selecionadas e hashes locais, sem assinatura. Não inclua esses arquivos em commits.

1. Confira cobertura e período UTC. Falhas parciais produzem erro ao final. Se atingir 50 mil registros por busca Exchange, divida o período com Hours e EndUtc. Repita com sobreposição para capturar atrasos. Um resultado vazio não garante auditoria habilitada.
2. Priorize logins bem-sucedidos de risco, sessões ou IPs do incidente e sucessos após falhas. O limite padrão é 5 eventos em 15 minutos. Códigos 50126, 50053 e 500121 entram no padrão por conta. Para várias contas na mesma origem, usa-se 50126. NAT, VPN, erros de senha e aplicativos desatualizados geram falsos positivos. Mudanças frente aos 7 dias anteriores são contexto. Um histórico curto ou ausente reduz a confiança.
3. Confira authenticationDetails, correlationId, sessionId e deviceDetail nos JSON pelo ID. Para envios e alterações, procura o sucesso sinalizado anterior mais próximo em até 2 horas por ator e sessão Entra. Sem sessão na auditoria, usa apenas sucessos de alta prioridade por ator e tempo. Confira operações delegadas, regras e MessageId no Purview e no rastreamento do Exchange. Send não prova entrega ou fraude. Confirme o acesso por canal independente.
4. Regras ativas com encaminhamento, redirecionamento, exclusão, mudança de pasta ou marcação de leitura entram na revisão. Sem destino de envio ou com todos os domínios reconhecidos no tenant, só entram na contagem. Domínio aceito não garante destino final interno, sobretudo com grupos, contatos ou roteamento híbrido. Destinos externos ou não resolvidos ficam visíveis. Encaminhamento da caixa é uma configuração separada. A auditoria histórica conserva metadados de operações mesmo quando a regra já foi apagada. Alterações correlacionadas podem aparecer sem conteúdo da regra.
5. Office procura o maior pico por conta, aplicativo, recurso, dispositivo e tipo, e o primeiro sucesso posterior no mesmo grupo. A conta administrativa continua na segurança. O filtro OfficeUPN afeta só o diagnóstico. Um prompt local pode não gerar evento.

```powershell
./GNR-Monitor.ps1 -Hours 96 -OfficeUPN 'ana@example.org','bia@example.org' -Threshold 5 -Minutes 15
./GNR-Monitor.ps1 -Hours 6 -EndUtc '2026-05-01T11:00:00Z'
```

Valide em período conhecido comparando IDs do Entra e do Purview. A demonstração usa dados fictícios. O script não bloqueia contas nem garante detectar uso de sessão roubada sem sinais registrados.

[Sign-ins Graph](https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-beta) · [Auditoria Exchange](https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog) · [Compatibilidade do módulo](https://learn.microsoft.com/powershell/exchange/exchange-online-powershell-v2)
