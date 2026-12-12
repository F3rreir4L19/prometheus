# Calibração dos clusters de DOM (M3d)

**Data** 2026-12-12 · **Corpus** `dom-corpus/1` · **Regra adotada** `dom-cluster/2`, raio 5

## Método

O corpus sintético tem 10 templates rotulados: lista de produtos, produto, login, configurações, artigo, índice de blog, busca, tabela de painel, 404 e checkout. Todos compartilham o mesmo layout (cabeçalho, navegação e rodapé). Cada página varia o tamanho das listas e tabelas, inclui ou não blocos opcionais (banner em 30% das páginas, aviso de cookies em 40%, breadcrumb em 50%) e muda texto, nonces e conteúdo de script. Pares estruturalmente próximos foram incluídos de propósito, como lista de produtos e blog, e login e configurações.

Cada seed gera 30 páginas por template, ou seja, 300 páginas e 44.850 pares. O fingerprint é `dom-structure/1` com `simhash64-shingle4/1`, e o agrupamento é o líder de `dom-cluster`. Falso merge é um par com rótulos diferentes no mesmo cluster. Falso split é um par com o mesmo rótulo em clusters diferentes. Os números abaixo agregam as seeds 1 a 20 e podem ser reproduzidos com:

```sh
cargo run --release -p prometheus-worker -- cluster-eval --seeds 20 --pages-per-template 30 --max-radius 16
```

## Resultado

| Raio | Seeds com falso merge | Falsos merges | Precisão média | Recall médio | Recall mínimo | Clusters (média) |
|---|---|---|---|---|---|---|
| 0 | 0/20 | 0 | 1.0000 | 0.184 | 0.147 | 147.2 |
| 1 | 0/20 | 0 | 1.0000 | 0.219 | 0.193 | 128.2 |
| 2 | 0/20 | 0 | 1.0000 | 0.282 | 0.258 | 108.3 |
| 3 | 0/20 | 0 | 1.0000 | 0.334 | 0.295 | 95.0 |
| 4 | 0/20 | 0 | 1.0000 | 0.391 | 0.343 | 81.8 |
| 5 (adotado) | 0/20 | 0 | 1.0000 | 0.452 | 0.391 | 69.5 |
| 6 | 0/20 | 0 | 1.0000 | 0.494 | 0.448 | 60.6 |
| 7 | 1/20 | 3 | 0.9999 | 0.530 | 0.467 | 51.9 |
| 8 | 1/20 | 3 | 0.9999 | 0.567 | 0.498 | 44.6 |
| 9 | 7/20 | 51 | 0.9990 | 0.609 | 0.531 | 38.0 |
| 10 | 10/20 | 194 | 0.9966 | 0.655 | 0.589 | 31.4 |
| 11 | 8/20 | 261 | 0.9958 | 0.705 | 0.622 | 27.3 |
| 12 | 16/20 | 648 | 0.9900 | 0.729 | 0.649 | 24.4 |
| 13 | 16/20 | 1768 | 0.9740 | 0.753 | 0.701 | 21.1 |
| 14 | 20/20 | 3494 | 0.9511 | 0.779 | 0.727 | 18.4 |
| 15 | 20/20 | 5028 | 0.9338 | 0.809 | 0.745 | 16.4 |
| 16 | 20/20 | 7391 | 0.9073 | 0.822 | 0.726 | 14.8 |

## Decisão

O raio 5 é o maior sem falso merge em nenhuma das 20 seeds com 2 bits de margem até o primeiro falso merge observado (raio 7, seed 8). Comparado ao raio 3 de `dom-cluster/1`, o recall médio sobe de 0,334 para 0,452 (+35%) e o número médio de clusters cai de 95 para 69,5. A mudança de raio cria a versão `dom-cluster/2`. Clusters da versão 1 continuam com sua versão, e a reconstrução só posiciona observações na versão vigente.

O teste `configured_radius_has_no_false_merges_on_the_labeled_corpus` fixa esse resultado. Ele exige zero falso merge no raio configurado em todas as seeds, recall mínimo de 0,39, falsos merges no raio 12 (prova de que o corpus consegue expô-los) e ganho de recall acima de 30% sobre o raio 3.

## Achados

- **Os primeiros falsos merges vêm de páginas pequenas, não dos pares parecidos.** No raio 7 a 9, os merges errados juntam 404 com login, ou 404 com busca sem resultados. Com pouco conteúdo principal, o layout comum domina o fingerprint. Os pares desenhados para confundir (lista e blog, login e configurações) só se misturam em raios maiores.
- **Os falsos splits vêm do tamanho das listas e dos blocos opcionais.** Uma lista de produtos com 4 itens e outra com 40 pesam de forma diferente nos shingles. O recall de 45% significa que a triagem ainda verá vários clusters por template.
- **SimHash sobre o conjunto de shingles foi testado e descartado.** Contar cada shingle uma única vez piorou o recall em todos os tamanhos de shingle testados (3, 4 e 6). Com menos features, os blocos opcionais passam a pesar mais.

## Limitações e próximos passos

- O corpus é sintético. A calibração com páginas reais rotuladas de programas autorizados deve repetir este método antes de aumentar o raio.
- Um `dom-structure/2` que ignore o layout comum do site (cabeçalho, navegação, rodapé) e colapse repetições de itens irmãos deve melhorar tanto os merges de páginas pequenas quanto os splits por tamanho de lista. Ele entraria como nova versão, medida com este mesmo comando.
- Um falso merge é reversível com `web-clusters split`. O teste `reviewer_splits_remove_false_merges_and_keep_observations` demonstra o fluxo com uma armadilha real: uma página de manutenção com o mesmo esqueleto do 404.
