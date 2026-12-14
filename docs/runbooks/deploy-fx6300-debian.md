# FX-6300 com Debian Server Minimal

## Host e build

Use SSD local com espaço para banco, WAL e exportações. Em Debian Minimal, instale `sqlite3`, `ca-certificates` e `binutils` pelos repositórios da distribuição. Use a mesma versão de Debian na Build Factory ou versão compatível para manter os requisitos da glibc. Compile e inspecione o binário no host de build.

```sh
make build-fx6300
readelf -h target/x86_64-unknown-linux-gnu/release/prometheus-worker
sha256sum target/x86_64-unknown-linux-gnu/release/prometheus-worker
```

Transfira binário, digest e fixtures por canal administrativo ou mídia local. Compare o digest no Debian. Use `target-cpu=x86-64` e verifique execução física no FX-6300 antes de liberar.

```sh
sudo useradd --system --user-group --home-dir /var/lib/prometheus-worker \
  --shell /usr/sbin/nologin prometheus
sudo install -d -o root -g prometheus -m 0750 /etc/prometheus-worker
sudo install -o root -g root -m 0755 prometheus-worker /usr/local/bin/prometheus-worker
sudo install -o root -g prometheus -m 0640 lab-scope.yaml shadow-targets.txt /etc/prometheus-worker/
```

## Unidade offline M0

Grave em `/etc/systemd/system/prometheus-shadow.service`.

```ini
[Unit]
Description=Prometheus shadow scope audit

[Service]
Type=oneshot
User=prometheus
Group=prometheus
StateDirectory=prometheus-worker
StateDirectoryMode=0700
UMask=0077
ExecStart=/usr/local/bin/prometheus-worker shadow-mode --scope /etc/prometheus-worker/lab-scope.yaml --targets /etc/prometheus-worker/shadow-targets.txt --action http
MemoryMax=3G
TasksMax=32
TimeoutStartSec=30s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
```

```sh
sudo systemd-analyze verify /etc/systemd/system/prometheus-shadow.service
sudo systemctl daemon-reload
sudo systemctl start prometheus-shadow.service
sudo journalctl -u prometheus-shadow.service -n 30 --no-pager
```

O Shadow Mode usa somente o binário do workspace e as fixtures. Instale futuras dependências externas apenas após revisão do manifesto com origem, versão, SHA-256, arquitetura e classe de intrusividade. A unidade M0 impede acesso IP.

## Backup e recuperação de SQLite WAL

O banco persistente fica em `/var/lib/prometheus-worker/prometheus.sqlite`, em filesystem local. O worker faz o backup online com `VACUUM INTO`, sem pausar os writers, e grava ao lado de cada cópia um manifesto com o digest do arquivo, as migrations aplicadas, o digest do schema e um digest por tabela ([ADR 0010](../adr/0010-backup-restore-drills.md)). Arquivo e manifesto ficam com permissão `0600`.

```sh
sudo install -d -o prometheus -g prometheus -m 0700 /var/backups/prometheus-worker
```

`/etc/systemd/system/prometheus-db-backup.service`:

```ini
[Unit]
Description=Prometheus worker database backup

[Service]
Type=oneshot
User=prometheus
Group=prometheus
UMask=0077
NoNewPrivileges=yes
PrivateNetwork=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/prometheus-worker /var/backups/prometheus-worker
ExecStart=/usr/local/bin/prometheus-worker db backup --db /var/lib/prometheus-worker/prometheus.sqlite --out /var/backups/prometheus-worker
ExecStartPost=/usr/local/bin/prometheus-worker db drill --db /var/lib/prometheus-worker/prometheus.sqlite --backups /var/backups/prometheus-worker
ExecStartPost=/usr/local/bin/prometheus-worker db contention --db /var/lib/prometheus-worker/prometheus.sqlite
```

`/etc/systemd/system/prometheus-db-backup.timer`:

```ini
[Unit]
Description=Daily Prometheus worker database backup

[Timer]
OnCalendar=*-*-* 03:30:00
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now prometheus-db-backup.timer
sudo systemctl start prometheus-db-backup.service
sudo journalctl -u prometheus-db-backup.service -n 20 --no-pager
```

Cada execução termina com o exercício: o worker restaura a cópia mais nova num diretório temporário dentro de `/var/backups/prometheus-worker`, confere digest e conteúdo, verifica se cada linha das tabelas append-only da cópia ainda existe no banco vivo e abre a cópia como o worker abriria. O relatório JSON traz `rpo_seconds`, `rto_ms` e `ok`. O serviço falha se a cópia mais nova tiver mais de 24 horas ou se o exercício passar de 30 minutos. Em seguida, `db contention` resume os contadores de escrita dos últimos sete dias e falha se `SQLITE_BUSY` passar de 1% com amostra suficiente ([ADR 0011](../adr/0011-postgresql-evaluation.md)). Trate falha desse serviço como alerta: duas falhas seguidas do exercício, ou uma de `db contention`, abrem o ADR de migração para PostgreSQL.

Proteja as cópias com criptografia e retenção conforme a política do operador, sempre movendo o arquivo junto com o seu `.manifest.json`. Uma cópia guardada em outro host continua verificável com `prometheus-worker db verify --backup <arquivo>`.

### Recuperação real

1. Pare todas as unidades que gravam no banco e o timer de backup, por exemplo `sudo systemctl stop prometheus-shadow.service prometheus-db-backup.timer`.
2. Mova o banco atual e os sidecars (`-wal`, `-shm`) para quarentena, sem apagar.
3. Confira a cópia: `prometheus-worker db verify --backup /var/backups/prometheus-worker/prometheus-<t>.sqlite`.
4. Restaure: `sudo -u prometheus prometheus-worker db restore --backup <arquivo> --to /var/lib/prometheus-worker/prometheus.sqlite`. O comando recusa destino existente e sidecars órfãos, porque um WAL antigo seria reaplicado na cópia.
5. Reabra o worker e o timer. Tudo o que foi gravado depois de `created_at` da cópia precisa ser recoletado.

Monitore idade do backup, tamanho do WAL e disponibilidade de disco.
