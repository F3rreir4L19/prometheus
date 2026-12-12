# ADR 0008 · Broker de triagem e livro-razão de chamadas

**Status** Aceita para o M4. O M4a implementa o contrato, a validação, o cache e o orçamento sem rede. O M4b implementa os adaptadores de OpenAI, Gemini e OpenRouter.

Este ADR detalha o ADR 0004 para a triagem de candidatos.

## Entrada

Uma requisição nomeia o programa, o candidato, o ativo e até 64 evidências distintas, mais fatos em JSON de até 32 KiB. Os fatos são montados pelo Prometheus a partir de campos já persistidos e redigidos (forma de rota, tipo de delta, classe de conteúdo). Conteúdo bruto de página nunca entra. Antes de qualquer outra etapa, o repositório confirma que o candidato pertence ao programa e ao ativo, e que cada evidência pertence ao candidato. Qualquer referência fora disso mantém o candidato em revisão sem consultar o modelo.

O prompt `triage-prompt/1` envia os fatos como uma string JSON rotulada como dado não confiável, junto do JSON Schema fechado de `TriageResult`. O modelo não recebe ferramentas nem credenciais de execução.

## Saída

A resposta do modelo é dado não confiável e passa por `triage-result/1`:

- no máximo 16 KiB, JSON válido e um objeto (o parsing derivado aceitaria um array posicional);
- parsing direto dos bytes, para que uma chave repetida seja erro em vez de "a última vence";
- schema fechado: campo extra, campo ausente, tipo errado ou disposição fora de `dismiss`, `needs_evidence` e `needs_human_review` são recusados;
- o `asset_id` precisa ser o da requisição, e cada evidência citada precisa estar na requisição, sem repetição. Evidência de outro programa nunca está na requisição, então também é recusada.

Uma resposta recusada é registrada com o uso consumido, nunca entra no cache e mantém o candidato em revisão.

## Cache

A chave `triage-cache/1` é o BLAKE3 do programa, das versões de schema, prompt e redação, da identidade do perfil (provedor, endpoint, modelo e teto de saída, sem a credencial), do ativo, das evidências ordenadas e dos fatos. Um acerto exige uma chamada concluída com a mesma chave no mesmo programa. O resultado armazenado é revalidado contra a requisição atual antes de ser servido. O acerto é registrado como `cache_hit` com custo zero, fica fora do orçamento e não contata o provedor.

## Orçamento

O orçamento diário por programa limita requisições, tokens e custo em microunidades da moeda configurada, por dia UTC. Antes de contatar o provedor, o broker reserva sob `BEGIN IMMEDIATE` o pior caso: tokens de entrada estimados (um token a cada três bytes) mais o teto de saída, e o custo correspondente. Se a reserva não couber, nenhuma linha é gravada e o candidato fica em revisão. Prompts acima do teto de entrada do perfil também ficam em revisão.

A chamada ao provedor acontece fora da transação. Ao terminar, a linha `reserved` vira `completed`, `rejected` ou `failed` exatamente uma vez, com o uso real. A contabilização do dia soma reservas abertas pelo valor reservado e chamadas encerradas pelo valor real. Uma falha do provedor (erro HTTP, timeout) não prova que nada foi consumido, então mantém a cobrança reservada. Uma reserva que fica aberta por queda do processo também continua contando contra o orçamento até uma reconciliação explícita. As duas escolhas são conservadoras.

Triggers garantem que uma chamada nasce `reserved` ou `cache_hit`, que só uma reserva pode ser encerrada, uma única vez, com uso e custo preenchidos. O encerramento não pode alterar identidade, chave, candidato, criação, moeda, dia nem os valores reservados. As comparações usam `IS NOT`, porque `<>` contra NULL deixaria um UPDATE anular esses campos. Só chamadas concluídas têm resultado. Cada acerto de cache recebe um ID aleatório gerado pelo SQLite, e acertos repetidos no mesmo segundo não colidem. O livro-razão não aceita exclusão.

## Adaptadores (M4b)

`runner::HttpModelClient` implementa `ModelClient` para os perfis do ADR 0004. Os adaptadores ficam no `runner`, junto dos demais clientes de rede, e o `intel` continua sem rede e sem credenciais. Cada adaptador envia só o prompt e o schema estrito mínimo `provider_schema()`, sem ferramentas. O validador local continua sendo a autoridade sobre a resposta.

| Perfil | Requisição | Resposta | Parada anormal |
|---|---|---|---|
| `open_ai` | `POST {endpoint}/responses`, `text.format` `json_schema` estrito, `max_output_tokens`, `store: false`, Bearer | `output[].content[]` do tipo `output_text`; `usage.input_tokens`/`output_tokens` | `status` diferente de `completed`, ou conteúdo `refusal` |
| `open_router`, `open_ai_compatible` | `POST {endpoint}/chat/completions`, `response_format` `json_schema` estrito, `max_tokens`, Bearer. Na OpenRouter, `provider.require_parameters` | `choices[0].message.content`; `usage.prompt_tokens`/`completion_tokens` | `finish_reason` diferente de `stop`, ou `refusal` |
| `gemini` | `POST {endpoint}/models/{model}:generateContent`, `systemInstruction`, `generationConfig.responseMimeType` e `responseJsonSchema`, `maxOutputTokens`, `x-goog-api-key` | `candidates[0].content.parts[].text`; `usageMetadata.promptTokenCount`; saída = `candidatesTokenCount` + `thoughtsTokenCount` | `finishReason` diferente de `STOP`, ou `promptFeedback.blockReason` |

Uma parada anormal marca a resposta como truncada. O broker a registra como `rejected` (`incomplete`) com o uso consumido, mesmo que o texto seja JSON válido. Sem uso informado, o adaptador contabiliza o pior caso reservado.

O cliente aceita só endpoint HTTPS sem credenciais na URL, query ou fragmento. Em testes aceita também HTTP de loopback numérico. Não segue redirects nem usa proxy ou retentativas. Tem timeout de conexão de 5 s, de leitura de 30 s e total de 60 s, e limita a resposta a 256 KiB. O nome do modelo aceita só caracteres seguros, sem `..`, porque entra no caminho do Gemini. A chave vem da variável de ambiente nomeada no perfil e não aparece em `Debug`, em erros nem no corpo da requisição.

**Pendências de verificação.** Os formatos acima foram conferidos na documentação oficial em 2026-12-12. Não foram confirmados literalmente os nomes `usage.input_tokens` e `output_tokens` da OpenAI, nem o uso de `responseJsonSchema` (em vez de `responseSchema`) no `generateContent` do Gemini. Os testes usam servidores de loopback. Uma chamada real por provedor, com uma chave de teste, deve confirmar o formato antes do uso em produção.
