# ADR 0013 · Relatório assistido

**Status** Aceita para o M7b

O aceite do M7 pede que cada afirmação relevante aponte para evidência, com revisão humana obrigatória e zero submissão automática. O M7a (ADR 0012) leva um achado até `human_validated`. Esta decisão cobre o trecho seguinte: o rascunho, `report_ready` e a aprovação para submissão manual.

## Decisão

1. **O rascunho é uma lista de afirmações.** O documento JSON tem um título e de 1 a 64 afirmações. Cada afirmação tem chave, seção (`summary`, `steps`, `impact` ou `remediation`), texto de até 4.000 caracteres e de 1 a 16 `evidence_id`. Campos desconhecidos são recusados. Toda afirmação cita evidência, inclusive a correção sugerida: o sistema não tenta decidir quais afirmações são relevantes.
2. **Só evidência do próprio candidato.** Cada `evidence_id` precisa ser evidência do candidato. Um rascunho escrito por modelo passa pelas mesmas regras, então não consegue inventar fonte nem citar evidência de outro achado.
3. **Texto com forma de segredo é recusado antes de persistir.** `intel::secrets` procura chave privada, chave AWS, tokens do GitHub e do Slack, JWT, credencial `Bearer`/`Basic`, atribuições como `password=` e sequências opacas longas. O rascunho volta para a pessoa operadora redigir. O detector reduz o risco, mas não prova ausência de segredo, e o rascunho continua sob revisão humana.
4. **Revisões seladas e append-only.** `report draft` grava a próxima revisão numa transação e a fecha com um selo que conta afirmações e ligações. O banco recusa o selo se alguma afirmação ficar sem evidência e recusa qualquer acréscimo depois dele. Rascunhos só existem em `human_validated` e `report_ready`, e repetir o conteúdo da revisão mais nova não grava nada. O conteúdo é identificado por `blake3:` do JSON.
5. **`report_ready` usa o rascunho mais novo.** O passo de máquina exige o rascunho selado mais recente. A operação desse passo e a de `human_approved_for_submission` incluem o ID e o digest do rascunho no hash e registram o rascunho em `candidate_operation_reports`. Uma revisão nova do rascunho invalida a aprovação de submissão dada à anterior, inclusive para escritas diretas no banco. A evidência fica congelada a partir de `report_ready`.
6. **A aprovação é para submissão manual.** `human_approved_for_submission` é o estado final. Ele registra que uma pessoa aprovou aquele rascunho. Não há comando, rota ou credencial de plataforma para submeter: a pessoa operadora submete pelo canal do programa.
7. **Renderização em Markdown.** `report show` imprime o rascunho com referências `[E1]` por afirmação e uma tabela de evidências com tipo, fonte, horário, reprodutibilidade e digest. Trechos que viram marcação Markdown no texto são escapados, então uma afirmação não abre título, link ou HTML. O cabeçalho diz se o rascunho foi aprovado para submissão manual.

## Consequências

- Até o M5 entrar no `main`, só os testes levam um achado até `human_validated`, gravando as linhas que o ledger de aprovações deixaria.
- O papel `ReportComposer` do M4 pode propor rascunhos no mesmo formato, e as regras acima valem para eles sem mudança.
- Anexos e trechos de evidência ficam fora do rascunho: ele aponta para o digest do conteúdo redigido.
