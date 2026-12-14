# ADR 0007 · Inteligência web offline

**Status** Aceita e implementada no M3: formas de rota (M3a), inventário (M3b), similaridade e clusters (M3c) e calibração (M3d).

O M3 organiza endpoints, JS e páginas já observados para que a triagem enxergue novidade sem ler duplicatas. Toda análise roda sobre arquivos locais e não abre conexões. Nenhuma saída analítica autoriza destino, amplia escopo ou substitui uma observação.

## Forma analítica de rota (M3a)

`intel::route` deriva de uma URL observada uma forma `route-shape/1` com esquema, host canônico, porta não padrão, caminho com marcadores e o conjunto ordenado de nomes de parâmetros de query. Valores de query e fragmento são descartados. A forma guarda a versão do algoritmo e um ID estável (BLAKE3 da versão e do template).

A substituição é conservadora. Na dúvida, o segmento fica literal: um falso split custa uma linha a mais na triagem, um falso merge esconde novidade.

| Marcador | Evidência exigida |
|---|---|
| `{uuid}` | Formato 8-4-4-4-12 hexadecimal |
| `{date}` | `AAAA-MM-DD` ou `AAAAMMDD` com mês e dia válidos |
| `{int}` | Somente dígitos, exceto anos de 1900 a 2099 |
| `{hash}` | Hexadecimal de 32, 40 ou 64 caracteres, com letra e dígito |
| `{hex}` | Hexadecimal de 16 caracteres ou mais, com letra e dígito |
| `{opaque}` | 20 caracteres ou mais do alfabeto base64url, com maiúscula, minúscula e dígito |
| `{slug}` | Somente por coorte: na mesma posição, com o mesmo prefixo, pelo menos 8 valores distintos, todos minúsculos com hífen |

Ficam literais: versões como `v1` e `v2`, anos, versões semânticas como `1.2.3`, `1.2.3-rc.1` e `1.2.3+build.5`, extensões de arquivo e qualquer segmento que não atenda à evidência da tabela. Um segmento com extensão é classificado pelo radical, e a extensão permanece. URLs com barra invertida em qualquer posição, caminhos com dot segments, barras duplicadas, escapes percentuais ou caracteres fora do conjunto seguro, e queries com mais de 64 nomes distintos não recebem forma. Truncar o conjunto de nomes fundiria rotas diferentes. Eles são contados como recusados.

O template separa a origem do caminho com um espaço, como em `https://api.acme.test /v1/users/{int}?page`. O Scope Engine rejeita espaço em qualquer alvo, então uma forma analítica avaliada como alvo resulta em `UNKNOWN`, mesmo sem marcadores. Chaves no caminho não bastariam: um template sem marcadores continuaria sendo uma URL válida. Associações entre URL e forma referenciam a observação original, e uma mudança de regra gera uma nova `algorithm_version` sem reescrever formas antigas.

## Inventário de endpoints e JS (M3b)

`web-inventory` importa dois artefatos locais: JSONL do katana (`request.method`, `request.endpoint`, `response.status_code`, `response.headers`, `response.body`, `response.xhr_requests` e `response.forms`) e HAR 1.2 (`log.entries[].request` e `.response`). O Prometheus não faz requisições nessa etapa. Cada arquivo é lido com limite de 64 MiB e 20 mil registros. Corpos acima de 2 MiB ou em base64 não são hasheados e ficam marcados.

Cada URL passa pelo Scope Engine com a ação que gerou o dado: `crawl` para o katana e `http` para o HAR. `DENY` e `UNKNOWN` são descartados antes de qualquer escrita, e só as contagens entram na auditoria. A gravação revalida o snapshot publicado e a decisão de cada URL sob o lock de escrita do SQLite. A origem e a rota gravadas precisam descrever a URL autorizada: a URL é exatamente origem mais caminho, e cada marcador de redação na rota cobre ao menos um caractere de um único segmento.

| Entidade | Conteúdo |
|---|---|
| Asset `web_origin` | Esquema, host canônico e porta não padrão |
| Asset `endpoint` | `MÉTODO origem+caminho?nomes`, com o caminho redigido e só os nomes de parâmetros |
| `endpoints` | Rota canônica, forma `route-shape/1` vigente e assinatura de parâmetros. É interpretação: a forma pode mudar de versão |
| Observação | Hash BLAKE3 do conteúdo redigido, status HTTP, classe de conteúdo, forma e ID da forma no momento, perfil de redação |

O perfil `web-body/1` substitui e-mails, JWTs, sequências hexadecimais de 32 caracteres ou mais e tokens de 24 caracteres ou mais com maiúscula, minúscula e dígito. O mesmo perfil redige o caminho da rota canônica, os literais da forma de rota e os nomes de parâmetros, antes de o ID da forma ser calculado. O corpo nunca é persistido, só o hash do texto redigido. Valores de query, cabeçalhos e cookies não são persistidos.

Toda importação é parcial: registra presença, endpoint novo (`new_asset`) e conteúdo alterado (`changed_asset`, comparado com a última observação do mesmo coletor), e nunca confirma ausência. Cada execução tem `run-key` e `observed_at` crescente por coletor. Uma repetição exata devolve os deltas originais.

### Ensaio local

```sh
workdir=$(mktemp -d)
cargo run -p prometheus-worker -- publish-scope --scope examples/web/web-scope.yaml --db "$workdir/web.sqlite"
cargo run -p prometheus-worker -- web-inventory --scope examples/web/web-scope.yaml --source katana \
  --input examples/web/katana-run1.jsonl --db "$workdir/web.sqlite" --run-key crawl-1 --observed-at "$(date +%s)"
cargo run -p prometheus-worker -- web-inventory --scope examples/web/web-scope.yaml --source har \
  --input examples/web/browser-session.har --dry-run
```

Gere o JSONL com `katana -u <alvo autorizado> -jsonl -o crawl.jsonl` e o HAR pela exportação do navegador ou do Burp. Os arquivos em `examples/web` são sintéticos.

## Similaridade estrutural e clusters reversíveis (M3c)

Corpos HTML recebem, no momento do import, um fingerprint `dom-structure/1` calculado sobre o texto já redigido. O fingerprint é o BLAKE3 da sequência de tags de abertura (nome e nomes de atributos ordenados) e de fechamento. Texto, valores de atributos, comentários e o conteúdo de `script`, `style`, `textarea`, `title` e similares ficam de fora. Assim, dados da página, nonces e strings dentro de scripts não alteram a estrutura. O SimHash `simhash64-shingle4/1` usa shingles de 4 tokens. O limite é de 100 mil tokens por página. Uma página truncada fica marcada em `dom_truncated`, guarda o hash estrutural do prefixo e não recebe SimHash, para nunca entrar num cluster por comparação parcial. Os dois valores ocupam as colunas `structural_hash` e `simhash` da observação, e a versão fica nos metadados. Esses campos derivam do conteúdo já hasheado e de uma versão de algoritmo, por isso ficam fora do digest de replay: uma execução gravada antes deles continua repetível.

**Parser.** O benchmark comparou o tokenizer do `html5ever` 0.40.1 com o `tl` 0.7.8 em casos adversariais e numa página sintética de 2 MiB. O `tl` tratou como estrutura tags dentro de `<script>`, `<textarea>` e CDATA, o que deixaria um script controlar o fingerprint, e contém 52 blocos `unsafe`. O `html5ever` seguiu a especificação em todos os casos e levou cerca de 37 ms por página (contra 27 ms do `tl`). Usamos só o tokenizer do `html5ever`, sem árvore, informando os elementos de texto bruto. O `lol_html` 3 ficou fora: sua API é de reescrita e traz dependências de seletores CSS.

**Clusters.** Agrupamento por líder, por programa, dentro de um raio de Hamming. `dom-cluster/1` usou raio 3. A versão vigente, `dom-cluster/2`, usa raio 5, calibrado no M3d. A atribuição é incremental: `web-clusters rebuild` posiciona só as observações sem participação viva e nunca reembaralha as existentes. Um cluster novo tem como líder a primeira observação que o fundou. Clusters, participações e decisões são append-only. Uma participação só recebe o instante de remoção, uma vez.

**Reversão.** `web-clusters split` fecha a participação, registra o revisor em `dedup_overrides` e mantém a observação intacta. A reconstrução seguinte respeita a decisão: a observação não volta ao cluster de onde saiu e pode fundar outro. O histórico mostra as duas participações, e cada cluster mantém sua `algorithm_version`. 
## Avaliação (M3d)

O corpus sintético `dom-corpus/1` (10 templates rotulados, layout comum, listas de tamanho variável, blocos opcionais e pares estruturalmente próximos) mede falsos merges e falsos splits por raio. `cluster-eval` reproduz a tabela publicada em [docs/research/2026-12-12-dom-cluster-calibration.md](../research/2026-12-12-dom-cluster-calibration.md). O raio 5 não teve falso merge em nenhuma das 20 seeds, com 2 bits de margem, e elevou o recall médio de 0,334 para 0,452 em relação ao raio 3. O teste de calibração fixa esse resultado, e o teste de reversão demonstra o fluxo de separação sobre o banco sem apagar observações.

Uma mudança futura de fingerprint ou de raio entra como nova versão e deve ser medida com o mesmo comando antes de ser adotada.
