# Contenção de escrita no SQLite WAL (M6b)

**Data** 2026-12-14 · **Teste** `crates/storage/tests/contention.rs`

## Pergunta

Com as configurações do ADR 0002 (WAL, `synchronous=FULL`, `busy_timeout` de 5 s), quanta concorrência de escrita o banco absorve antes de `SQLITE_BUSY` se aproximar do limite de 1%?

## Método

`concurrent_writers_and_backups_stay_below_the_busy_threshold` inicia `W` processos. Cada um abre o banco com `open_local` e executa `T` transações `BEGIN IMMEDIATE`, cada uma com `B` eventos de auditoria, e registra o resultado de cada uma em `write_outcomes`, como o worker faz. Enquanto os processos gravam, o processo pai faz backups online com `VACUUM INTO` em sequência. Ao final, `contention_report` dá a taxa.

```sh
cargo test --release -p storage --test contention --no-run
PROMETHEUS_CONTENTION_WRITERS=24 PROMETHEUS_CONTENTION_TXNS=50 PROMETHEUS_CONTENTION_BATCH=2000 \
  <binário do teste> --exact concurrent_writers_and_backups_stay_below_the_busy_threshold --nocapture
```

Ambiente: WSL2, Intel Core Ultra 7 265K (8 núcleos visíveis), ext4 sobre NVMe, build release.

## Resultados

| Processos | Transações | Linhas por transação | Backups durante a carga | `SQLITE_BUSY` | Taxa | Duração |
|---|---|---|---|---|---|---|
| 6 | 1.200 | 200 | 14 | 0 | 0% | 1,9 s |
| 6 | 600 | 2.000 | 13 | 0 | 0% | 11,5 s |
| 12 | 1.200 | 200 | 14 | 0 | 0% | 2,0 s |
| 12 | 1.200 | 2.000 | 14 | 0 | 0% | 20,1 s |
| 24 | 1.200 | 2.000 | 14 | 0 | 0% | 23,6 s |
| 24 | 1.200 | 2.000 | 13 | 2 | 0,16% | 20,4 s |
| 48 | 1.200 | 2.000 | 13 | 4 | 0,33% | 24,7 s |

Numa execução anterior com 24 processos, a escrita do próprio contador recebeu `SQLITE_BUSY` e derrubou o processo de carga. Por isso o worker e o teste tentam o contador três vezes e nunca falham o comando por causa dele.

## Leitura

- Backups online não causaram `SQLITE_BUSY`: em WAL, `VACUUM INTO` é um leitor e não bloqueia writers.
- O primeiro `SQLITE_BUSY` aparece com 24 writers simultâneos e transações de 2.000 linhas. O busy handler do SQLite tenta de novo em intervalos e não respeita ordem de chegada, então um writer pode esperar mais de 5 s enquanto outros passam. É inanição sob carga extrema, não transação longa.
- O worker foi desenhado com concorrência pesada de um e lotes de até 10 mil domínios. Mesmo a carga de 48 processos ficou em um terço do limite do ADR 0002.

## Limitações

A carga é sintética e roda em hardware mais rápido que o FX-6300. Num disco mais lento, cada transação dura mais e a fila cresce, então a taxa real precisa vir dos contadores em operação, via `db contention`. A contagem é por comando, não por transação interna. Uma coleta `--source all` que grava duas fontes conta como uma escrita.
