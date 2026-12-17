# GNR Monitor · Microsoft 365

Execute no **PowerShell 7.4 ou mais recente** em Windows, Linux ou macOS com suporte aos módulos Microsoft. Use uma pasta privada e uma sessão interativa. Na primeira autenticação, o script identifica a conta e o tenant pelo Graph e grava ambos em monitor.local.json para validar as próximas execuções. Uma configuração anterior continua válida. Para trocar de cliente, use outra pasta de projeto com configuração separada. O arquivo monitor.local.json fica fora do Git. Para reaproveitar indicadores antigos, adicione os IPs originais em original, IPs correlacionados em expanded e IDs de sessão em sessions, como listas de strings JSON. As listas começam vazias. Não publique esses dados.

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Repository PSGallery
Install-Module ExchangeOnlineManagement -Scope CurrentUser -MinimumVersion 3.7.2 -Repository PSGallery
./GNR-Monitor.ps1 -Hours 48
```

## Autenticação e escopo

Por padrão, entre uma vez pelo código de dispositivo do Microsoft Graph com a conta corporativa do cliente. Use apenas códigos gerados no seu terminal. A primeira execução pode exigir consentimento administrativo para **AuditLog.Read.All** e **AuditLogsQuery-Exchange.Read.All**. Verifique também função de leitura de relatórios do Entra e acesso à pesquisa de auditoria do Purview. O script cria uma pesquisa no Purview, aguarda até dez minutos e lê as páginas de resultados. Não altera caixas, mensagens ou políticas. A pesquisa pode ficar no histórico do Purview.

O modo padrão procura envios e alterações de regras e permissões no período. O estado atual das regras e dos encaminhamentos exige o modo completo.

```powershell
./GNR-Monitor.ps1 -Hours 48 -FullExchange
```

Esse modo usa duas autenticações independentes, Graph e Exchange Online. Ele substitui a pesquisa Graph do Purview por Search-UnifiedAuditLog e consulta Get-Mailbox, Get-InboxRule, Get-Recipient e Get-AcceptedDomain. Confira o acesso a esses comandos no tenant. Conta ou tenant divergentes interrompem as consultas do Exchange. Use uma sessão interativa, sem SYSTEM. O parâmetro Stage é interno.

## Como interpretar Report.html

- **Staff sign-ins to verify** destaca acessos bem-sucedidos com risco Microsoft, indicador de incidente ou sequência preocupante de falhas. Um novo IP ou uma cidade diferente isoladamente ficam fora dos alertas. País e dispositivo inéditos juntos entram em revisão quando há histórico da conta nos sete dias anteriores. Para várias falhas seguidas de sucesso, dispositivo ou IP familiar reduz a prioridade sem apagar outros sinais.
- **Follow-up actions** mostra ações até duas horas após um sucesso de alta prioridade. O vínculo mais forte exige mesma conta e sessão. Sem sessão, operações sensíveis podem aparecer por proximidade de horário, com vínculo fraco. Um envio comum sem sessão fica de fora. Confirme o resultado, o ID no Purview e a entrega no rastreamento do Exchange.
- **Office sign-in help** explica o código, o pico de falhas ou desafios e eventual sucesso posterior no mesmo aplicativo, recurso, dispositivo e tipo. Um aplicativo pode repetir pedidos automaticamente. Um prompt do Word pode não aparecer nos logs.
- **Staff networks** usa localização aproximada do Entra e o número de sistema autônomo (ASN). A tabela local cobre alguns provedores canadenses. Para ASNs desconhecidos, o script consulta RIPEstat e, se necessário, o arquivo público do IPverse no GitHub. Apenas o número da rede é incluído na consulta. Os serviços podem ver o IP de saída do computador que executa o script. Use `-OfflineAsn` para desativar essas consultas. O resultado é reutilizado na mesma execução. Após 30 segundos o script deixa de iniciar novas pesquisas de redes. A contagem por IP considera contas distintas de funcionários com sucesso no período. A tabela mostra apenas o último sucesso por conta e IP, por ordem de conta e horário UTC. Adicione outros em `providers` no monitor.local.json, por exemplo `"providers":{"852":"TELUS"}`. A consulta ASN é independente da geolocalização DB-IP. A rede pode ser móvel ou fixa. VPNs e operadoras podem indicar outra cidade.
- **Administrators** separa a conta autenticada. Adicione outras contas administrativas em `adminAccounts` como lista de e-mails. Operações rotineiras e volumes de envio ficam fora do painel.
- **Mail protection** no modo completo mostra a contagem de regras internas selecionadas e separa destinos externos de nomes ambíguos. Um endereço ou nome único de caixa interna pode ser reconhecido. Contatos, grupos e nomes duplicados exigem confirmação. O destino final de redirecionamentos encadeados não é garantido.
- **Incomplete data** indica falha parcial. Confira permissões e repita com períodos menores se necessário. Mesmo pesquisas concluídas dependem de licença, retenção e atraso de ingestão. Verifique Entra P1/P2 para acesso aos logs e P2 para detalhes de risco. O endpoint de sign-ins beta pode mudar.

A pasta indicada no terminal contém o relatório, evidências selecionadas em JSON e hashes SHA-256. Mantenha acesso restrito. Exemplo.html usa dados fictícios.

[Sign-ins Graph](https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-beta) · [Pesquisa no Purview](https://learn.microsoft.com/graph/api/security-auditcoreroot-post-auditlogqueries?view=graph-rest-1.0) · [Auditoria Exchange](https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog)

## Origem da localização

A coluna **Location source** identifica o Microsoft 365 (Entra ID). A coluna **External IP lookup (manual)** exibe somente anotações locais. Para comparar estimativas, adicione no objeto de monitor.local.json uma propriedade como `"ipLookups":{"192.0.2.1":"Example City (WhatIsMyIPAddress)"}`. A consulta de ASN identifica a rede. Por padrão, a coluna **Public location (DB-IP)** consulta https://api.db-ip.com/v2/free/ por HTTPS com cada IP público exibido, inclusive IPv6. O serviço recebe o IP consultado e vê o IP de saída. O script não envia contas, tokens ou horários dos eventos. Confirme a política de privacidade do cliente e os termos do serviço antes de usar. Para desativar, execute `./GNR-Monitor.ps1 -OfflineGeo`. Adicione `-OfflineAsn` para desativar também consultas de ASN. O script agrupa IPs dos eventos de login antes de construir o HTML, priorizando alertas. Cada IP público distinto sem cache gera no máximo uma requisição por execução. Não agrupa 32 IPs em uma única chamada. O cache geo.local.json guarda os resultados válidos por 24 horas. Proteja esse arquivo, que contém IPs. Entradas expiradas são descartadas na próxima execução online. Limites e indisponibilidade aparecem no relatório. A estimativa atual pode diferir da registrada pelo Entra na data do acesso. As anotações não alteram alertas ou classificações de risco.

## Portal Bowes

Mantenha Bowes.template.html junto ao script. Depois de gerar Report.html, abra somente esse arquivo no navegador com JavaScript habilitado. Ele funciona offline. Selecione uma conta para ver a linha do tempo em UTC com os acessos e ações correlacionadas. Use a pesquisa, os filtros de atividade, o tema claro ou escuro e Print / PDF para imprimir a seção atual. O HTML contém dados de todas as seções, inclusive as que não estão visíveis. Trate-o como confidencial.

O teto local de segurança é de 500 tentativas diárias por pasta, configurável com `-GeoLimit 100`, por exemplo. O contador geo.quota.local.json muda de dia à meia-noite da Europa Central (Europe/Paris). Isso é uma configuração local e não uma garantia de disponibilidade do serviço. Outros computadores ou aplicações podem compartilhar a cota do provedor. Falhas contam como tentativas. O script pausa novas consultas ao atingir o teto ou receber HTTP 403/429. Não há fallback para HTTP sem criptografia. O painel Data quality mostra as chamadas novas, os acertos de cache e as consultas ignoradas.
