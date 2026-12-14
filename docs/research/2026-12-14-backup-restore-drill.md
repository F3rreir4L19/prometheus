# Exercício de backup e restauração do SQLite (M6a)

**Data** 2026-12-14 · **Código** `crates/storage/src/backup.rs`, teste `drill_at_scale`

## Pergunta

O backup online com manifesto e a restauração verificada cabem no RPO de 24 horas e no RTO de 30 minutos do ADR 0002 com volumes realistas, e com memória compatível com o `MemoryMax=3G` do FX-6300?

## Método

O teste `drill_at_scale`, ignorado por padrão, cria um banco WAL com `N` ativos, `N` observações e `N` eventos de auditoria sintéticos. Em seguida mede o backup (snapshot, inspeção, digests e manifesto), a restauração verificada, a verificação de histórico e a abertura com `open_local`. O RTO é a soma dos três últimos passos, que é o que `db drill` mede.

```sh
cargo test --release -p storage --test backup --no-run
PROMETHEUS_DRILL_DIR=/caminho/no/mesmo/disco PROMETHEUS_DRILL_ROWS=1000000 \
  /usr/bin/time -f "maxrss_kb=%M" <binário do teste> drill_at_scale --ignored --nocapture --exact
```

Ambiente: WSL2 em Intel Core Ultra 7 265K, ext4 sobre NVMe, build release com `target-cpu=x86-64`. O FX-6300 não estava disponível; o trabalho é de uma thread só, e a execução presa a um núcleo com `taskset -c 0` deu o mesmo tempo (8,6 s de RTO com 1M linhas por tabela).

## Resultados

| Linhas por tabela | Banco vivo | Cópia | Backup | Restauração verificada | Histórico | Abertura | RTO | RSS máximo |
|---|---|---|---|---|---|---|---|---|
| 100 mil | 53 MB | 50 MB | 0,9 s | 0,8 s | 0,15 s | 2 ms | 1,0 s | 27 MiB |
| 1 milhão | 552 MB | 522 MB | 9,2 s | 8,5 s | 1,7 s | 2 ms | 10,2 s | 28 MiB |
| 3 milhões | 1,70 GB | 1,61 GB | 29 s | 27 s | 7,0 s | 3 ms | 34 s | 30 MiB |

O tempo cresce de forma linear com o volume e a memória fica praticamente constante: digests e `EXCEPT` são feitos pelo SQLite em streaming.

## Leitura

- **RTO.** Com 1,6 GB, 34 segundos. Mesmo supondo o FX-6300 quatro vezes mais lento por núcleo e um SSD SATA, o resultado fica na casa de 2 a 3 minutos, uma ordem de grandeza abaixo de 30 minutos.
- **RPO.** Depende só da frequência do timer. Com backup diário e exercício a cada execução, o pior caso é 24 horas mais o atraso aleatório de 15 minutos; o exercício falha antes disso se o timer parar.
- **PostgreSQL.** Backup e restauração não acionam a condição de migração do ADR 0002. As outras duas condições, segundo writer em outro host e taxa de `SQLITE_BUSY` acima de 1%, ainda precisam de medição em operação.

## Limitações

Dados sintéticos têm linhas pequenas e uniformes; bancos reais com corpos HTTP redigidos ou fingerprints maiores terão mais bytes por linha, e o tempo acompanha os bytes. A medição no hardware de destino fica para o primeiro exercício real do timer no FX-6300.
