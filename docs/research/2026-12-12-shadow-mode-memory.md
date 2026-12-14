# Memória e tempo do Shadow Mode (issue #2)

**Data** 2026-12-12 · **Ambiente** WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2), Intel Core Ultra 7 265K, 8 vCPUs e 23 GiB visíveis, rustc 1.100.1

O binário foi compilado como o release do FX-6300: `x86_64-unknown-linux-gnu` com `target-cpu=x86-64` (baseline, sem AVX). O pico de RSS depende das estruturas de dados e deve se repetir no FX-6300. O tempo de parede será maior lá, por ter CPU mais antiga e memória mais lenta. O ensaio no aparelho continua recomendado antes do deploy.

## Como reproduzir

```sh
scripts/bench-shadow.sh
```

O script gera escopos sintéticos com 10, 1.000 e 10.000 regras (exclusão, wildcard, prefixo de URL e CIDR em proporções iguais) e arquivos de alvos com 10 mil a 1 milhão de linhas (domínios, URLs, cadeias de redirect, IPs e linhas inválidas). Ele mede o tempo e o pico de RSS com o GNU `time`, com a saída descartada.

## Resultado

| Caso | Tempo (s) | Pico de RSS (MiB) |
|---|---|---|
| 10 regras, 10000 linhas | 0.00 | 5.2 |
| 10 regras, 100000 linhas | 0.04 | 5.3 |
| 10 regras, 1000000 linhas | 0.45 | 5.4 |
| 1000 regras, 10000 linhas | 0.03 | 6.8 |
| 1000 regras, 100000 linhas | 0.26 | 6.8 |
| 1000 regras, 1000000 linhas | 2.57 | 6.8 |
| 10000 regras, 10000 linhas | 0.29 | 23.9 |
| 10000 regras, 100000 linhas | 2.49 | 23.7 |
| 10 regras, 1 linha de 64 MiB | 0.02 | 5.4 |
| 10 regras, 1 linha de 512 MiB | 0.16 | 5.6 |

## Achados

- **A memória não depende do número de linhas.** O Shadow Mode lê e avalia em streaming: 1 milhão de linhas usa o mesmo RSS que 10 mil.
- **A memória e o tempo crescem com as regras.** São cerca de 24 MiB com 10.000 regras. O tempo por alvo é linear no número de regras: cerca de 0,45 µs com 10 regras, 2,6 µs com 1.000 e 26 µs com 10.000. Escopos reais costumam ter dezenas a centenas de regras. Se aparecerem escopos com dezenas de milhares, um índice por sufixo de domínio resolve o gargalo.
- **Uma linha gigante crescia a memória sem limite.** Antes da correção, uma linha de 64 MiB sem quebra levava o RSS a 69,3 MiB, crescendo junto com a linha. Uma linha de alguns GiB estouraria o `MemoryMax=3G` do FX-6300 e violaria o invariante de limites de bytes do AGENTS.md. Agora o leitor guarda no máximo 64 KiB por linha. Uma linha maior vira um alvo malformado (`UNKNOWN`), e a leitura continua na linha seguinte: 512 MiB numa linha só usam 5,6 MiB. O documento de escopo do Shadow Mode também passou a ser lido com o limite de 1 MiB, igual aos outros comandos.

Com 10.000 regras e 1 milhão de linhas, o caso não foi medido para manter o script abaixo de 15 segundos. Pela linearidade, a estimativa é de cerca de 25 s.
