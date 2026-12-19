# Modelo de ameaças

**Ativos** Autorização vigente, credenciais de programa, observações redigidas, identidade do revisor, trilha de auditoria e disponibilidade do FX-6300. Entradas externas, artefatos analíticos, callbacks e respostas de modelos cruzam fronteiras de confiança.

| Ameaça | Controle | Prova |
|---|---|---|
| Instrução injetada em HTML/JS ou em resposta de modelo | Conteúdo tratado como dado, schema fechado, referências internas validadas e IA isolada de ferramentas | M0 rejeita campos extras; teste futuro deve enviar fixture com instruções e verificar somente classificação |
| Escape via wildcard, IDNA, URL ambígua, redirect ou IPv4-mapped IPv6 | Correspondência canônica, exclusões, bloqueio de sintaxe ambígua e hop independente | Testes unitários e propriedades de `scope-engine` |
| DNS rebinding ou atribuição incorreta a cloud/CDN | Atribuição não concede escopo; qualquer integração futura deve verificar destino no ponto de uso | Contrato de segurança; M0 usa somente arquivos locais |
| Snapshot antigo ou política alterada | Janela de validade, ponteiro ativo, escopo de job imutável e revalidação | Testes de engine e migrations |
| Vazamento de API keys ou dados de observação | HMAC local por programa, nenhum payload bruto em log, allowlist de campos antes de transmissão | Teste HMAC e saída do Shadow Mode |
| Replay, callback adulterado ou expirado no Telegram | Assinatura interna, chat/revisor permitidos, TTL, nonce, hash, snapshot e CAS | DTO e constraints em M0; teste de concorrência e identidade fica em M5 |
| APK ou conta de controle comprometida | Grants por postura, porta única, autenticação independente, revogação de chave/dispositivo | Ensaio com conexões permitidas e proibidas antes de ativar o controle |
| Pressão de RAM, stdout infinito ou hang no FX-6300 | Fila limitada, limites de bytes/tempo, `MemoryMax=3G` e concorrência pesada de um | Contratos e unidade offline; testes de processo usam fixtures locais inofensivas |
| Perda do SSD, adulteração de banco ou WAL excessivo | Permissões locais, trilha append-only, verificação e exercícios de backup | Migrations cobrem mutações e WAL real; `db drill` restaura, confere manifesto e histórico append-only, e mede RPO/RTO (ADR 0010) |
| Supressão de novidade por false merge | Associação reversível e versão de algoritmo | Caso rotulado com reversão prevista em M3 |
| Achado promovido por modelo ou sem revisão humana | Evidência só cita observação e herda o coletor como fonte; duas fontes distintas; passos humanos exigem aprovação consumida para o hash exato; nenhum comando de submissão | Testes `findings` do storage e do worker (ADR 0012) |
| Relatório com afirmação sem prova, segredo vazado ou submissão automática | Toda afirmação cita evidência do candidato; detector de segredos antes de persistir; rascunhos selados; aprovação de submissão presa ao rascunho; nenhum comando de submissão | Testes `reports` do storage e do worker (ADR 0013) |
| Painel copiado para fora do nó expõe alvos ou evidência | Métricas só agregadas; HTML estático sem script nem recurso externo, com CSP `default-src 'none'` | Testes `metrics` e `dashboard` conferem ausência de hosts, títulos e IDs (ADR 0014) |
| Análise avaliada com a resposta em mãos, ou veredito usado para reabrir um achado | Disposição só antes do veredito e da validação; veredito fechado e só de acréscimo; `valid` exige a validação aprovada; `invalid` fecha o candidato | Testes `calibration` e mutação dos triggers (ADR 0015) |
| Pedido capturado para ler a fila de eventos, ou evento antigo repetido ao controle | Pedido assinado, com janela de 120 s e ordem crescente; tipos separados por sentido; assinatura, TTL e barreira de início em cada evento | Testes `relay` e `collect` (ADR 0016) |

O risco residual inclui comprometimento de administrador, política manual mal revisada, dados mal classificados e perda simultânea do host e do backup. Preserve registros redigidos para investigação e confirme mudanças de autoridade com revisão humana.
