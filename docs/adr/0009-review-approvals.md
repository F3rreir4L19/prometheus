# ADR 0009 · Aprovações de revisão consumidas uma vez

**Status** Aceita para o M5. O M5a implementa o livro de aprovações no worker e a confirmação assinada. O M5b liga o Telegram e o transporte do controle até o worker.

A RFC define que uma confirmação humana exige identidade do revisor, chat, TTL, nonce, hash da operação, snapshot vigente e consumo atômico no Data Plane. Uma aprovação nunca amplia o escopo: ela autoriza somente a operação identificada pelo hash, na revisão de escopo em que foi emitida.

## Emissão

`approval issue` cria uma aprovação `pending` ligada a uma revisão existente do programa e ao head publicado de escopo naquele instante. O nonce tem 256 bits gerados pelo SQLite. O TTL vai de 1 s a 1 hora e é cortado pelo fim da validade da revisão de escopo. Sem head vigente, nada é emitido.

## Consumo

`approval confirm` recebe um envelope `review_confirmed` assinado com HMAC-SHA256. O canal de revisão usa uma chave própria (`PROMETHEUS_REVIEW_KEY_ID` e `PROMETHEUS_REVIEW_KEY`), separada da chave de heartbeat do worker. Antes de tocar no banco, o worker exige o ID de chave esperado, assinatura válida, o tipo de evento correto e `issued_at` a no máximo 120 s do relógio local.

Depois, sob `BEGIN IMMEDIATE`, as verificações seguem esta ordem:

1. a aprovação existe e está `pending` (um replay falha aqui);
2. o revisor está na allowlist e o chat é o vinculado a ele (antes de qualquer outra coisa, para que um estranho não aprenda nada sobre a aprovação);
3. o TTL não venceu (uma aprovação vencida passa a `expired`);
4. o nonce, o hash da operação e o snapshot coincidem;
5. o snapshot da aprovação ainda é o head publicado do programa e está dentro da validade.

O relógio é lido depois de obter o lock de escrita, e não antes, porque a espera pelo lock pode atravessar o vencimento. Só então `UPDATE ... WHERE state = 'pending'` grava `consumed`, o revisor e o chat. Imediatamente antes do commit, o relógio é lido de novo: se a aprovação venceu nesse intervalo, o consumo é desfeito, a aprovação passa a `expired` e a tentativa é registrada como vencida. A emissão também lê o relógio sob o lock. Duas confirmações concorrentes disputam o lock de escrita, e a segunda encontra a aprovação já consumida.

Uma tentativa inválida (chat, revisor, nonce, hash ou snapshot errado) **não** consome nem rejeita a aprovação. Assim, quem não tem as credenciais não consegue bloquear o fluxo de quem tem. Toda tentativa, aceita ou não, vai para `approval_attempts` com o desfecho.

## Banco (migração 0008)

Uma aprovação nasce `pending`, sem dados de consumo. Ela sai de `pending` uma única vez, para `consumed`, `expired` ou `rejected`, sem alterar identidade, programa, revisão, snapshot, hash, nonce ou horários. As comparações usam `IS NOT`, porque um UPDATE que anulasse esses campos passaria por `<>`. `consumed` exige revisor e chat. Aprovações e tentativas não aceitam exclusão, e tentativas não aceitam alteração.
