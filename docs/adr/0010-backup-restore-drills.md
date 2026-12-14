# ADR 0010 · Backup verificado e exercícios de restauração

**Status** Aceita para o M6a

O ADR 0002 manda fazer backup online e só abrir um ADR de migração para PostgreSQL quando backup e restauração medidos excederem RPO de 24 horas ou RTO de 30 minutos em dois exercícios consecutivos. Para medir, o exercício precisa ser repetível e o resultado precisa ser verificável. Um `.backup` seguido de `integrity_check` mostra que o arquivo abre, mas não mostra que a cópia é a que foi gravada, que o schema e os triggers vieram junto, nem que nada do histórico se perdeu.

## Decisão

O worker ganha `db backup`, `db verify`, `db restore` e `db drill`, todos sobre `storage::backup`.

**Backup.** `VACUUM INTO` grava um snapshot consistente numa transação de leitura, sem bloquear writers em WAL, e compacta o arquivo. O destino é reservado com `create_new` e permissão `0600`, num arquivo oculto no mesmo diretório. O relógio é lido imediatamente antes do snapshot e vira `created_at`, o ponto de recuperação. A cópia é aberta como `immutable`, sem gerar WAL nem SHM, e passa por `integrity_check` e `foreign_key_check`. Depois o worker grava o manifesto `prometheus-backup/1`:

- tamanho e BLAKE3 do arquivo;
- migrations aplicadas, com versão e checksum, que precisam ser prefixo das migrations embutidas no binário;
- BLAKE3 de todos os objetos do schema, triggers incluídos;
- para cada tabela, número de linhas e BLAKE3 das linhas renderizadas com `quote()` e ordenadas. O digest não depende de `rowid`, que o `VACUUM` pode renumerar.

Só então arquivo e manifesto são renomeados para o nome final, com `fsync` do arquivo e do diretório. Uma cópia de binário mais novo, com migration desconhecida ou alterada, é recusada.

**Restauração.** O destino não pode existir, nem seus sidecars `-wal`, `-shm` e `-journal`: um WAL antigo ao lado da cópia seria reaplicado nela. O arquivo parcial é reservado antes de qualquer limpeza, então uma restauração concorrente para o mesmo destino falha sem apagar o parcial da outra. O worker copia o arquivo para um oculto no diretório de destino calculando o BLAKE3 dos bytes escritos. Ele confere esse digest, refaz a inspeção na cópia, compara tudo com o manifesto e só então renomeia. Qualquer divergência apaga a cópia parcial e informa a falha (`FileDigest`, `Integrity`, `ForeignKeys`, `Migrations`, `Schema`, `Tables` ou `Manifest`).

**Vínculo histórico.** `check_history` anexa a cópia restaurada ao banco vivo e classifica cada tabela pelos triggers, com espaços e quebras de linha normalizados. Contam só triggers `BEFORE DELETE ON` ou `BEFORE UPDATE ON` com `RAISE(ABORT` e sem `WHEN`. Tabela protegida contra DELETE e UPDATE é append-only: toda linha da cópia precisa existir, idêntica, no banco vivo (`EXCEPT` vazio). Tabela protegida só contra DELETE, como uma execução que ainda recebe `finished_at` ou uma aprovação que muda de estado, tem a identidade verificada: toda chave primária da cópia precisa existir. Tabelas com proteção condicional ou por coluna, como `tool_runs`, ficam de fora, para não acusar perda em atualização legítima. Assim, tabelas criadas por migrations futuras entram sem lista manual. Uma linha ou chave da cópia ausente no banco vivo indica perda ou adulteração e falha com `History`.

**Exercício.** `db drill` escolhe a cópia mais nova com manifesto legível, mede `rpo_seconds` como a idade de `created_at`, restaura num diretório temporário, faz a verificação de histórico, abre a cópia com `open_local` e mede `rto_ms`. Ele imprime o relatório JSON e falha se RPO passar de 24 horas ou RTO de 30 minutos (ambos configuráveis). O runbook do FX-6300 roda backup e exercício juntos num timer diário.

## Ensaios de falha

`crates/storage/tests/backup.rs` cobre:

- `SIGKILL` num processo que grava linhas de auditoria em transações seguidas. Depois de reabrir, `integrity_check` dá `ok`, toda linha confirmada está presente e no máximo a transação em voo se perde. A cópia feita do banco após o crash restaura e passa no histórico.
- Backups tirados enquanto outra tarefa grava: cada cópia é consistente e é prefixo do banco vivo.
- Bit invertido no arquivo, manifesto com linhas, schema ou migrations alterados, manifesto de outro formato.
- Destino existente e WAL órfão no destino.
- Linha append-only apagada do banco vivo com o trigger removido, que o exercício detecta.
- Migration desconhecida no banco de origem.

## Consequências

As medições estão em [`docs/research/2026-12-14-backup-restore-drill.md`](../research/2026-12-14-backup-restore-drill.md). Com 1,6 GB, o RTO medido foi de 34 segundos, longe do limite de 30 minutos, e a memória ficou em cerca de 30 MiB independentemente do tamanho. Nenhuma condição do ADR 0002 para migrar ao PostgreSQL foi atingida por backup e restauração.

O manifesto não é assinado. Ele protege contra corrupção e erro operacional, não contra quem consegue reescrever arquivo e manifesto juntos; esse caso continua coberto pelas permissões locais e por guardar cópias fora do host. Um backup não cobre o que foi gravado depois de `created_at`: essas coletas precisam ser refeitas, o que o RPO de 24 horas já admite.
