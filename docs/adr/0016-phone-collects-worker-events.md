# ADR 0016 · O telefone busca os eventos no worker

**Status** Aceita. Substitui, para o controle no telefone, o envio direto do worker descrito nas ADRs 0005 e 0009.

O worker enviava heartbeats, resumos e anúncios de revisão ao controle por HTTPS. O Redmi não tem como receber essa conexão: não há forma confirmada de usar `tailscale serve` com o app oficial do Tailscale para Android, e o Grant só libera o sentido telefone → worker. Rodar `tailscaled` dentro do Termux não tem pacote oficial e abriria uma porta no telefone.

## Decisão

1. Os remetentes do worker não mudam. Eles entregam os eventos assinados a `serve-review`, em loopback (`--control-url http://127.0.0.1:8766`).
2. `serve-review` mantém os eventos em memória: o último heartbeat e uma fila de até 64 resumos e anúncios. Com a fila cheia, ele responde 503 e o remetente falha, em vez de perder o evento em silêncio.
3. O controle faz um `POST /v1/worker-events/collect` a cada 10 s, com um `events_requested` assinado com a chave de controle. A resposta traz os envelopes originais, e o controle verifica a assinatura de cada um.
4. O pedido seguinte leva as assinaturas dos eventos já tratados, e só então o worker os descarta. Uma resposta perdida é repetida. Uma confirmação perdida também.

As rotas só existem quando `PROMETHEUS_WORKER_ID`, `PROMETHEUS_CONTROL_KEY_ID` e `PROMETHEUS_CONTROL_KEY` estão definidos no `serve-review`. Uma configuração parcial é erro de inicialização. No controle, a busca é ativada por `PROMETHEUS_WORKER_EVENTS_URL`, que precisa ser HTTPS ou HTTP de loopback numérico.

## Proteções

- **Pedido:** exige assinatura, ID de chave, worker e relógio a no máximo 120 s. A ordem `(issued_at, sequence)` é estritamente crescente, então um pedido capturado não lê a fila de novo. Isso importa porque o anúncio de revisão carrega o nonce.
- **Sentido:** a mesma chave assina nos dois sentidos, mas cada rota aceita só os seus tipos de evento. Um pedido não entra na fila, e um heartbeat não serve como pedido.
- **Heartbeat repetido:** o TTL, a ordem e a barreira de início do controle continuam iguais. Um heartbeat antigo não adia o alerta.
- **Eventos em espera:** resumos e anúncios buscados na fila são aceitos por até 1 hora, para sobreviver a uma ausência do telefone. Anúncios também respeitam o próprio TTL. Eventos emitidos antes do início do controle são recusados e descartados.
- **Chaves:** as de controle e de revisão continuam diferentes. `serve-review` passa a ler as duas.

## Consequências

- O telefone não abre porta na tailnet, e o Grant continua com um só sentido e uma só porta (`tcp:8443`).
- O alerta de ausência cobre o worker, o `serve-review`, o proxy da tailnet e a rede do telefone, sem distinguir entre eles.
- Um anúncio de revisão pode levar até 10 s para chegar ao Telegram.
- A fila não vai para o disco. Reiniciar o `serve-review` perde o que ainda não foi buscado, e reiniciar o controle descarta os anúncios anteriores. Nos dois casos, é preciso emitir outra aprovação. O resumo perdido continua no banco do worker.
- Se o relógio do worker estiver adiantado em relação ao do telefone, o evento espera na fila até o horário dele. Mantenha os dois sincronizados.
