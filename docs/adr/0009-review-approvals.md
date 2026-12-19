# ADR 0009 · Aprovações de revisão consumidas uma vez

**Status** Aceita e implementada no M5: livro de aprovações e confirmação assinada (M5a), Telegram e transporte entre controle e worker (M5b).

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

## Fluxo com o Telegram (M5b)

1. `approval issue --control-url` emite a aprovação e a anuncia ao controle num `review_requested` assinado com a chave do worker. Com o controle no telefone, o anúncio fica no `serve-review` até o controle buscá-lo ([ADR 0016](0016-phone-collects-worker-events.md)).
2. O controle aceita o anúncio só se a revisão estiver configurada, se ele tiver sido emitido depois que o controle iniciou e se chegar dentro do TTL do canal de eventos (ou, quando buscado na fila do worker, dentro do TTL da própria aprovação). Ele guarda a aprovação em memória, no máximo 64 pendentes, com descarte das vencidas, e recusa um anúncio repetido.
3. O Telegram recebe uma mensagem com um botão **Aprovar**. O `callback_data` é `approve:` mais 32 caracteres hex: o SHA-256 da chave de revisão, do ID da aprovação e do nonce. Quem não tem a chave não consegue adivinhá-lo, ele não revela o nonce e cabe no limite de 64 bytes. A mensagem mostra só os 12 primeiros caracteres do ID da aprovação e do hash da operação, e o tempo restante.
4. No clique, o controle exige que o usuário do Telegram esteja na allowlist (`PROMETHEUS_REVIEWERS`, com entradas `id:usuário_telegram:chat`) e que o chat da mensagem seja o chat dele e o chat de notificações. Então assina um `review_confirmed` com a chave de revisão e o entrega ao worker.
5. `serve-review`, que escuta só em loopback e fica atrás do proxy restrito da tailnet, aplica a mesma validação de `approval confirm`. Ele responde 200 ao consumir, 409 com o motivo quando recusa e 401 para assinatura inválida, com corpo limitado a 16 KiB.
6. O controle responde ao clique com "Aprovado", "Recusado: motivo" ou "Worker indisponível". Só o consumo ou uma recusa terminal (`not_pending`, `expired`, `stale_snapshot`, `unknown_approval`, `nonce_mismatch`, `operation_mismatch`) remove a aprovação da memória. Recusas de identidade, chat ou relógio e falhas de transporte a mantêm pendente, para que outro revisor autorizado ainda possa aprovar dentro do TTL.
7. Se o Telegram falhar ao enviar o botão, o controle tenta de novo com espera exponencial (até 6 tentativas, no máximo 64 em espera), e para quando a aprovação vence ou é resolvida. O worker não reenvia o anúncio, porque o controle o recusaria como repetido.

O controle verifica revisor e chat como defesa em profundidade, mas a autoridade é do worker, que repete todas as verificações e é o único que consome. O nonce existe só no worker, na memória do controle e dentro do envelope assinado entre os dois. Ele nunca vai para o Telegram nem para logs.

O controle ativa a revisão só quando `PROMETHEUS_REVIEW_KEY_ID`, `PROMETHEUS_REVIEW_KEY`, `PROMETHEUS_REVIEWERS` e `PROMETHEUS_WORKER_REVIEW_URL` estão todos definidos, e exige o Telegram configurado. Uma configuração parcial é erro de inicialização. A URL do worker precisa ser HTTPS, ou HTTP de loopback numérico.
