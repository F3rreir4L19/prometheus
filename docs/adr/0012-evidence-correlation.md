# ADR 0012 · Correlação de evidência

**Status** Aceita para o M7a

O M7 exige que cada afirmação relevante aponte para evidência e que a decisão final fique com a pessoa operadora. O esquema inicial já previa `candidate_findings`, `evidences`, `reviews` e `approvals`, sem regras de escrita. Esta decisão fixa essas regras no banco, antes do relatório assistido (M7b).

## Decisão

1. **Um candidato por ativo e tipo.** `finding open` cria um achado candidato para um ativo que já está no inventário do programa. O ID é estável sobre programa, ativo e tipo, e abrir de novo devolve o mesmo candidato. Todo achado nasce em `candidate`.
2. **Evidência cita uma observação.** `finding cite` liga o candidato a uma observação armazenada do mesmo programa e ao digest `blake3:` do conteúdo já redigido. A fonte da evidência é o coletor dessa observação, copiado pelo banco e conferido por trigger. Uma resposta de modelo não gera observação e por isso nunca conta como fonte. Evidências são append-only e não mudam depois que o achado chega a `report_ready`.
3. **Fontes independentes são coletores distintos.** `evidence_complete` exige evidência de pelo menos dois coletores. Duas evidências do mesmo coletor contam como uma fonte.
4. **Cada passo é uma transição registrada.** `candidate_transitions` guarda origem, destino, digest do conjunto de evidências, hash da operação, aprovação e horário. O estado de `candidate_findings` só muda quando existe a transição correspondente, só avança na ordem do domínio e nenhum achado é apagado.
5. **Passos humanos exigem aprovação consumida para aquele passo.** `approved_for_validation`, `human_validated` e `human_approved_for_submission` exigem uma aprovação `consumed`. Ela precisa ser de uma revisão deste candidato, ter `operation_hash` igual ao do passo e ter sido emitida sob o head publicado e válido do programa. Cada aprovação carrega um único passo. O hash cobre candidato, origem, destino e o digest das evidências, e uma evidência nova invalida a aprovação anterior. Passos de máquina (`evidence_complete` e `human_review_required`) recusam aprovação.
6. **Correlação sugere, não decide.** `finding show` agrupa a evidência por fonte e lista a observação mais recente de cada coletor ainda não citado, no próprio ativo ou em ativos ligados por `asset_relations`, com o tipo de relação. Citar continua sendo um ato explícito.
7. **Relatório fica para o M7b.** Um trigger recusa `report_ready` até o M7b trazer rascunhos com afirmações ligadas a `evidence_id`. Não há comando de submissão: a pessoa operadora submete fora do sistema.

## Integração com o M5

A emissão e o consumo de aprovações são do M5a (ADR 0009). `finding plan` mostra o `operation_hash` que o revisor aprova. Depois do merge, o fluxo de revisão emite a aprovação para esse hash, o Telegram a consome e `finding advance --approval` registra o passo. Os testes do M7a gravam as linhas que o ledger deixaria. Com o M5a no `main`, o helper de teste precisa preencher `consumed_by` e `consumed_chat_id`.

## Consequências

- Um achado com uma única fonte fica em `candidate` até haver corroboração de outro coletor.
- Gravações diretas no banco que pulem passos, troquem a fonte, apaguem evidência ou forjem aprovação são recusadas por triggers.
- A pontuação de novidade e de evidência continua vazia até a calibração (M7d).
