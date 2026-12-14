# ADR 0011 · Avaliação do PostgreSQL: permanecer no SQLite e medir

**Status** Aceita para o M6b

## Contexto

O ADR 0002 manda abrir um ADR de migração para PostgreSQL quando pelo menos uma destas condições for sustentada:

1. Um segundo writer em outro host passa a ser necessário para o objetivo de disponibilidade.
2. Mais de 1% das escritas terminam com `SQLITE_BUSY` em sete dias, depois de corrigir transações longas.
3. Backup e restauração medidos excedem RPO de 24 horas ou RTO de 30 minutos em dois exercícios consecutivos.

Até o M6a, nenhuma dessas condições era medida em operação.

## Avaliação

**Segundo writer.** A topologia do ADR 0003 tem um worker, o FX-6300, como único dono do banco. O controle no Redmi recebe eventos assinados e entrega confirmações ao worker pela API de revisão; ele não abre o banco. Nenhum marco do roadmap pede um segundo host gravando. A condição não está presente.

**`SQLITE_BUSY`.** O worker passa a contar o resultado de cada comando que grava (`publish-scope`, `passive-sync` fora de `--dry-run`) na tabela `write_outcomes`, por dia e operação: `committed`, `busy` (qualquer código estendido com primário 5) ou `failed`. `prometheus-worker db contention` calcula a taxa sobre `committed + busy` nos últimos sete dias. Falhas que não competiram pelo lock, como validação, ficam fora da taxa, para não diluí-la. O comando falha quando a taxa passa de 1% com amostra suficiente (sete dias completos de contadores e pelo menos 100 escritas). O runbook executa esse comando junto do backup diário. A carga sintética está em [`docs/research/2026-12-14-sqlite-write-contention.md`](../research/2026-12-14-sqlite-write-contention.md): zero `SQLITE_BUSY` até 12 processos gravando ao mesmo tempo com backups online. Com 24 a 48 processos, entre 0,16% e 0,33%, por inanição no busy handler. Isso fica bem abaixo de 1%, com uma carga muito acima do desenho, que tem concorrência pesada de um.

**Backup e restauração.** O M6a mediu RTO de 34 segundos para 1,6 GB, com RPO dado pelo timer diário ([ADR 0010](0010-backup-restore-drills.md)). A condição não está presente.

**Custo de migrar.** Somando as migrations dos PRs abertos (0001 a 0009): 27 tabelas, 51 triggers (49 com `RAISE(ABORT)`), 9 `CHECK (json_valid(...))`, colunas BLOB e índices parciais. O código de storage usa `BEGIN IMMEDIATE` em 6 a 9 caminhos por branch, `randomblob` para IDs, `VACUUM INTO` e `sqlite_master`/`pragma_table_info` no backup. No PostgreSQL, cada trigger vira uma função PL/pgSQL, `json_valid` vira `jsonb`, BLOB vira `bytea`, `BEGIN IMMEDIATE` vira `SERIALIZABLE` ou lock explícito com retry, e backup passa a ser `pg_dump` ou basebackup, com um servidor a mais para operar no FX-6300. Esse custo só se justifica quando uma das condições aparecer.

## Decisão

Permanecer no SQLite WAL. Não criar migrations PostgreSQL agora. As três condições ficam observáveis:

- `db drill` falha quando RPO ou RTO passam do limite (ADR 0010);
- `db contention` falha quando `SQLITE_BUSY` passa de 1% numa janela suficiente;
- uma mudança de topologia com segundo writer exige revisão deste ADR antes de ser implementada.

Duas falhas consecutivas do exercício, ou `db contention` falhando, abrem o ADR de migração. Esse ADR segue o roteiro do ADR 0002: migrations próprias, mapeamento explícito de tempo, JSON, BLOB e triggers, ensaio de exportação e importação com contagem, chaves, digests e trilha, corte com writers pausados e cópia SQLite verificada para rollback. O manifesto `prometheus-backup/1` já fornece contagem e digest por tabela para esse ensaio.

## Consequências

Comandos que gravam passam a fazer uma escrita extra, curta, para o contador. Se essa escrita falhar três vezes, o worker avisa no stderr e mantém o resultado do comando. Nessa situação a contagem subestima o busy, e o aviso no journal serve de sinal. Todo comando que grava passa por `database::track`:
- `publish-scope`, `passive-sync` e `web-inventory`, exceto em dry run;
- `web-clusters`;
- `finding`, `report` e `calibration`, nos subcomandos que gravam (`show` e `report` só leem e não contam).

As aprovações são contadas no pool já aberto (`database::track_on`), ao redor da gravação no livro-razão: `approval-issue` na emissão e `approval-confirm` em cada confirmação que chega ao livro-razão, pela CLI ou pelo `serve-review`. Uma confirmação recusada antes do banco, por assinatura ou formato, não conta. O que acontece depois do commit (anúncio ao controle, saída no stdout) não transforma uma escrita feita em falha. Por isso a saída usa uma escrita que devolve erro, e não `println!`, que entraria em pânico com o stdout fechado ou cheio e impediria a contagem.
