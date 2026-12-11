# ADR 0006 · Importação de políticas oficiais das plataformas

**Status** Aceita para a implementação local do M2

O ADR 0001 permite aceitar fontes nativas depois de verificá-las. Este ADR define essa verificação para HackerOne, Bugcrowd e Intigriti sem criar um caminho de publicação novo.

## Decisão

`import-platform-scope` lê uma fixture local ou consulta a API de pesquisador da plataforma e grava um documento de escopo versão 1 normalizado, com `source: platform_native`. O comando nunca publica. A pessoa operadora revisa o documento e o publica com `publish-scope`, o mesmo comando do fluxo manual. Os comandos seguintes carregam o mesmo arquivo, e o `source_hash` continua sendo o BLAKE3 do documento revisado. Quem não tem conta na plataforma continua no fluxo manual.

O documento normalizado carrega um bloco `platform` com a plataforma, o identificador externo do programa, a origem da leitura (`fixture` ou o caminho da API consultada, sem credenciais) e o BLAKE3 do payload bruto. Cada regra carrega a proveniência do item de origem. O banco grava a plataforma e o identificador externo em `programs`, e a origem e o digest do payload em `scope_snapshots`. Um `program_id` já associado a outra plataforma ou a outro identificador externo é recusado.

## Fail-closed

- Uma exclusão de ativo web, ou de tipo desconhecido, que não pode ser compilada recusa o documento inteiro e lista a proveniência do item. Descartar a exclusão deixaria um wildcard permitido cobrir o alvo excluído. `--accept-unresolved-exclusions` emite o documento mesmo assim e registra os itens no relatório, para revisão explícita. Exclusões de apps móveis, hardware e código-fonte não afetam alvos web e são apenas contadas.
- Um item sem tier reconhecido vira exclusão. Os tiers aceitos da Intigriti são exatamente `Tier 1` a `Tier 5` e `No Bounty`. Qualquer outro valor, como `Tier pending`, bloqueia.
- Um payload que identifica outro programa recusa o documento. No Bugcrowd, `engagement_id` precisa ser igual a `--program`.
- Uma inclusão de tipo desconhecido, ambíguo ou não suportado (apps móveis, código-fonte, hardware, texto livre) fica retida e não vira regra. O alvo continua `UNKNOWN`, portanto bloqueado. O relatório conta os itens retidos.
- Um campo semântico ausente ou com valor desconhecido (`eligible_for_submission`, `in_scope`, tier ou tipo da Intigriti) retém a inclusão ou recusa o documento quando o item puder ser uma exclusão.
- Um payload paginado com página seguinte recusa o documento. O cliente HTTP segue a paginação até o fim, com limite de páginas e de bytes, antes de compilar.
- Dois itens com o mesmo identificador de origem e conteúdos divergentes recusam o documento. O ID da regra inclui um digest do identificador de origem, então a sanitização não funde itens distintos.

## Semântica de ações

A plataforma declara o que está em escopo, não a intensidade permitida. Uma inclusão importada concede somente `passive`, `dns` e `http` para domínio e wildcard, `http` para prefixo de URL e `http` para IP e CIDR. `crawl`, `safe_scan` e `oob` exigem edição explícita do documento na revisão. Exclusões valem para todas as ações. Redirects continuam avaliados a cada hop contra o snapshot vigente.

## Validade

O snapshot importado vale de `now` até `now + ttl`, com TTL padrão de 24 horas e máximo de 7 dias. Uma revisão expirada ou substituída devolve `UNKNOWN`. `publish-scope` continua exigindo `supersedes_id` igual ao head do programa.

## Clientes

| Plataforma | Endpoint | Autenticação | Estado do formato |
|---|---|---|---|
| HackerOne | `GET /v1/hackers/programs/{handle}/structured_scopes`, `page[size]=100`, segue `links.next` | Basic com usuário e token da API | Confirmado na referência oficial |
| Intigriti | `GET /external/researcher/v1/programs/{id}` e `GET .../programs/{id}/domains/{versionId}` | Bearer com token pessoal | Confirmado pela ferramenta oficial `intigriti/iqs`. Exclusão quando o tier contém "out of scope" |
| Bugcrowd | `GET https://hacker-api.bugcrowd.com/v1/engagements/{id}/scope` | `Authorization: Token …` | Confirmado com respostas reais. Listas `in_scope` (com `id`) e `out_of_scope` (sem `id`, identificado por posição e valor). Muitos alvos em escopo são nomes de exibição sem host e ficam retidos. `--program` é o UUID do engagement |

O cliente aceita somente HTTPS com TLS validado, ou HTTP de loopback numérico em testes. Redirects estão desabilitados, e cada requisição tem timeout próprio. O payload agregado é limitado a 4 MiB. Credenciais vêm de variáveis de ambiente e nunca aparecem em `Debug`, erros, relatórios ou no documento.

## Ensaio local

```sh
workdir=$(mktemp -d)
cargo run -p prometheus-worker -- import-platform-scope --platform intigriti --program acme \
  --fixture examples/platforms/intigriti-domains.json --out "$workdir/acme.json"
cargo run -p prometheus-worker -- shadow-mode --scope "$workdir/acme.json" \
  --targets examples/shadow-targets.txt --action http
cargo run -p prometheus-worker -- publish-scope --scope "$workdir/acme.json" --db "$workdir/inventory.sqlite"
```

Sem `--fixture`, o comando lê `HACKERONE_API_USERNAME` e `HACKERONE_API_TOKEN`, `BUGCROWD_API_TOKEN` ou `INTIGRITI_API_TOKEN`. Sem a variável, ele falha antes de qualquer rede e o fluxo manual continua disponível. Os fixtures em `examples/platforms` são sintéticos e usam `.test` e faixas de documentação.
