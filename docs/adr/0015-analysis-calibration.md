# ADR 0015 · Calibração da análise

**Status** Aceita para o M7d

O M7 pede calibração da análise. A triagem (regras ou um perfil de modelo, ADR 0008) sugere o que fazer com cada candidato. A pessoa revisora decide no fim. Sem comparar as duas coisas, não dá para saber se a análise esconde achados reais ou só gera ruído.

## Decisão

1. **Disposição antes do veredito.** `analysis_dispositions` guarda uma disposição por analisador e candidato: `dismiss`, `needs_evidence` ou `needs_human_review`, o mesmo vocabulário do `triage-result/1`. O analisador é um identificador com versão (`rules-1`, `gpt-triage-1`). Repetir a mesma disposição é replay, e uma diferente é conflito. Uma disposição gravada depois do veredito, ou depois da validação humana, avaliaria a análise com a resposta em mãos: o Rust recusa e um trigger também.
2. **Veredito humano fechado.** `human_verdicts` guarda um veredito por candidato, `valid` ou `invalid`, com a identidade do revisor. Não há campo livre, então nenhum texto, host ou segredo entra por aqui.
   - `valid` exige a transição `human_validated` já registrada, que por sua vez exigiu aprovação consumida, snapshot vigente e hash da operação (ADR 0012). O veredito não cria autoridade nova: ele só rotula uma validação que já passou pelo portão.
   - `invalid` é recusado depois da validação humana, porque contradiria uma aprovação já consumida.
   - Um veredito `invalid` fecha o candidato. Nenhum passo seguinte, humano ou de máquina, é aceito, no Rust (`FindingFault::JudgedInvalid`) e por trigger. Bloquear é a direção segura. O candidato fechado sai da fila de revisão e do funil do painel, e aparece numa contagem própria de fechados.
3. **Só acréscimo.** As duas tabelas recusam UPDATE e DELETE.
4. **Relatório em contagens.** `calibration_report` e `prometheus-worker calibration report` devolvem, por analisador:
   - a matriz disposição × veredito, com os pendentes;
   - **descartes de achados válidos** (`dismiss` e `valid`), o erro caro, mostrado como status crítico no painel;
   - concordância (`dismiss` com `invalid`, as outras duas com `valid`), precisão do escalonamento e precisão do descarte.

   As taxas saem como `hits`/`of`, sem ponto flutuante, para que o tamanho da amostra fique visível. Abaixo de 30 julgados, o painel marca a amostra como pequena. Nenhum host, tipo de achado, ID de candidato ou revisor sai no relatório. Os testes conferem isso.
5. **Painel.** O `dashboard` ganha a seção "Calibração da análise", lida na mesma transação das outras métricas.

## Consequências

- Até o M4 entrar, a disposição é gravada pelo comando `calibration disposition`. Depois do merge, o broker de triagem grava a disposição do `TriageResult` concluído no mesmo passo, e as respostas recusadas ficam de fora, porque não sugerem nada.
- O comando de veredito é local. No M5, o fluxo de revisão pelo Telegram pode gravar o veredito junto da decisão, com a identidade já verificada.
- A calibração mede a análise, não a altera. Ajustar regras ou trocar de modelo continua sendo decisão humana, e a regra de que `UNKNOWN` mantém o bloqueio não muda.
