# ADR 0007 · Inteligência web offline

**Status** Aceita para o M3. A seção de formas de rota vale a partir do M3a. As demais seções orientam M3b a M3d e serão detalhadas nelas.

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

## Próximas fatias

- **M3b, inventário:** endpoints e JS lidos de arquivos locais (formato de entrada decidido no M3b). Cada URL passa pelo Scope Engine antes de ser gravada, e `UNKNOWN` é descartado com contagem. O conteúdo é redigido antes do hash BLAKE3, e a observação registra o perfil e a versão da redação.
- **M3c, similaridade:** fingerprint estrutural de DOM sob regra versionada e SimHash de 64 bits sobre shingles do DOM normalizado. Clusters em `dedup_clusters` e `dedup_memberships` mantêm `algorithm_version` e histórico. Merge e reversão nunca apagam observações. O parser de HTML será escolhido por benchmark nessa fatia.
- **M3d, avaliação:** corpus sintético rotulado que publica falsos merges e falsos splits por versão de algoritmo e demonstra a reversão.
