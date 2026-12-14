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

A unidade fica em [`deploy/fx6300/systemd/prometheus-shadow.service`](../../deploy/fx6300/systemd/prometheus-shadow.service), com o mesmo sandbox das outras: sem rede, sem banco e com o sistema de arquivos só para leitura.

```sh
sudo install -o root -g root -m 0644 deploy/fx6300/systemd/prometheus-shadow.service /etc/systemd/system/
```

```sh
sudo systemd-analyze verify /etc/systemd/system/prometheus-shadow.service
sudo systemctl daemon-reload
sudo systemctl start prometheus-shadow.service
sudo journalctl -u prometheus-shadow.service -n 30 --no-pager
```

O Shadow Mode usa somente o binário do workspace e as fixtures. Instale futuras dependências externas apenas após revisão do manifesto com origem, versão, SHA-256, arquitetura e classe de intrusividade. A unidade M0 impede acesso IP.

## Primeira carga

Publique o escopo revisado como o usuário `prometheus`. O worker cria o banco com permissão `0600`, e os arquivos `-wal` e `-shm` herdam essa permissão.

```sh
sudo install -d -o prometheus -g prometheus -m 0700 /var/lib/prometheus-worker
sudo -u prometheus prometheus-worker publish-scope --scope /etc/prometheus-worker/<escopo-revisado>.yaml --db /var/lib/prometheus-worker/prometheus.sqlite
```

## Backup e recuperação de SQLite WAL

O banco persistente fica em `/var/lib/prometheus-worker/prometheus.sqlite`, em filesystem local. O worker faz o backup online com `VACUUM INTO`, sem pausar os writers, e grava ao lado de cada cópia um manifesto com o digest do arquivo, as migrations aplicadas, o digest do schema e um digest por tabela ([ADR 0010](../adr/0010-backup-restore-drills.md)). Arquivo e manifesto ficam com permissão `0600`.

As unidades ficam versionadas em [`deploy/fx6300/systemd`](../../deploy/fx6300/systemd). Copie os arquivos sem editar. Os caminhos são fixos: o binário fica em `/usr/local/bin`, a configuração em `/etc/prometheus-worker`, o banco em `/var/lib/prometheus-worker` e as cópias em `/var/backups/prometheus-worker`.

```sh
sudo install -d -o prometheus -g prometheus -m 0700 /var/backups/prometheus-worker
sudo install -o root -g root -m 0644 deploy/fx6300/systemd/prometheus-db-backup.* /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/prometheus-db-backup.service
sudo systemctl daemon-reload
sudo systemctl enable --now prometheus-db-backup.timer
sudo systemctl start prometheus-db-backup.service
sudo journalctl -u prometheus-db-backup.service -n 20 --no-pager
```

O serviço roda `db backup`, depois `db drill` e depois `db contention`, sem rede e com o mesmo sandbox das outras unidades. O timer dispara às 03:30, com até 15 minutos de atraso aleatório, e recupera uma execução perdida quando a máquina volta a ligar (`Persistent=true`).

Cada execução termina com o exercício: o worker restaura a cópia mais nova num diretório temporário dentro de `/var/backups/prometheus-worker`, confere digest e conteúdo, verifica se cada linha das tabelas append-only da cópia ainda existe no banco vivo e abre a cópia como o worker abriria. O relatório JSON traz `rpo_seconds`, `rto_ms` e `ok`. O serviço falha se a cópia mais nova tiver mais de 24 horas ou se o exercício passar de 30 minutos. Em seguida, `db contention` resume os contadores de escrita dos últimos sete dias e falha se `SQLITE_BUSY` passar de 1% com amostra suficiente ([ADR 0011](../adr/0011-postgresql-evaluation.md)). Trate falha desse serviço como alerta: duas falhas seguidas do exercício, ou uma de `db contention`, abrem o ADR de migração para PostgreSQL.

Proteja as cópias com criptografia e retenção conforme a política do operador, sempre movendo o arquivo junto com o seu `.manifest.json`. Uma cópia guardada em outro host continua verificável com `prometheus-worker db verify --backup <arquivo>`.

### Recuperação real

1. Pare tudo o que abre o banco: `sudo systemctl stop prometheus-review-api.service prometheus-db-backup.timer prometheus-dashboard.timer prometheus-shadow.service`. Confira com `systemctl list-units 'prometheus-*'` que nenhuma unidade está ativa.
2. Mova o banco atual e os sidecars (`-wal`, `-shm`) para quarentena, sem apagar.
3. Confira a cópia: `prometheus-worker db verify --backup /var/backups/prometheus-worker/prometheus-<t>.sqlite`.
4. Restaure: `sudo -u prometheus prometheus-worker db restore --backup <arquivo> --to /var/lib/prometheus-worker/prometheus.sqlite`. O comando recusa destino existente e sidecars órfãos, porque um WAL antigo seria reaplicado na cópia.
5. Reabra o worker e o timer. Tudo o que foi gravado depois de `created_at` da cópia precisa ser recoletado.

Monitore idade do backup, tamanho do WAL e disponibilidade de disco.

## Painel diário

O painel ([ADR 0014](../adr/0014-metrics-dashboard.md)) é gerado às 04:30, depois da janela de backup, em `/var/lib/prometheus-worker/dashboard/painel.html`. O serviço só lê o banco e grava um arquivo, sem rede.

```sh
sudo install -d -o prometheus -g prometheus -m 0750 /var/lib/prometheus-worker/dashboard
sudo install -o root -g root -m 0644 deploy/fx6300/systemd/prometheus-dashboard.* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now prometheus-dashboard.timer
sudo systemctl start prometheus-dashboard.service
```

O arquivo sai com permissão `0600`. Para levá-lo ao celular, copie como root por um canal administrativo (`scp` a partir da máquina de administração, ou mídia local). A tailnet continua restrita à API de controle, então não publique o painel por ela.

## Segredos

As chaves ficam em arquivos de ambiente `root:prometheus` com modo `0640`, fora do repositório. Os modelos em [`deploy/fx6300/env`](../../deploy/fx6300/env) mostram só os nomes das variáveis. Gere cada chave no próprio host, com 32 bytes ou mais, e use chaves diferentes para controle e revisão.

```sh
sudo install -o root -g prometheus -m 0640 deploy/fx6300/env/control.env.example /etc/prometheus-worker/control.env
sudo install -o root -g prometheus -m 0640 deploy/fx6300/env/review.env.example /etc/prometheus-worker/review.env
sudo install -o root -g prometheus -m 0640 deploy/fx6300/env/reviewers.yaml.example /etc/prometheus-worker/reviewers.yaml
openssl rand -base64 48   # cole o valor no arquivo com sudoedit, nunca na linha de comando
sudoedit /etc/prometheus-worker/control.env /etc/prometheus-worker/review.env /etc/prometheus-worker/reviewers.yaml
```

Não registre os valores em log, histórico do shell nem tickets. Para trocar uma chave, edite o arquivo, reinicie a unidade e atualize o mesmo valor no controle.

## Heartbeat e API de revisão

`prometheus-heartbeat.service` envia heartbeats assinados ao controle no celular. A unidade só alcança endereços da tailnet (`100.64.0.0/10` e `fd7a:115c:a1e0::/48`). `PROMETHEUS_CONTROL_URL` é a origem HTTPS do controle na tailnet.

`prometheus-review-api.service` roda o `serve-review` em `127.0.0.1:8766`, com acesso só a loopback ([ADR 0009](../adr/0009-review-approvals.md)). O controle chega até ele pelo proxy da tailnet, na porta que o Grant libera ao telefone (`tcp:8443`, ver o [runbook do Redmi](deploy-redmi-note10-termux.md)):

```sh
sudo install -o root -g root -m 0644 deploy/fx6300/systemd/prometheus-heartbeat.service deploy/fx6300/systemd/prometheus-review-api.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now prometheus-heartbeat.service prometheus-review-api.service
sudo tailscale serve --bg --https=8443 http://127.0.0.1:8766
tailscale serve status
```

Confira de fora, a partir do telefone, que só a porta 8443 responde, e que SSH, a porta 8766 e o banco não respondem. Grants são cumulativos: revise regras mais amplas que alcancem o mesmo worker.

## Coleta passiva

O `passive-sync` com provedores (`crtsh`, `subfinder`) acessa serviços externos. Ele só roda à mão, num programa com escopo revisado e publicado, depois da autorização humana para aquele programa ([ADR 0005](../adr/0005-local-inventory-delta.md)). Por isso não há timer para ele aqui. Um timer só entra depois de uma revisão separada dos limites operacionais.

## Verificação das unidades

As sete unidades passam em `systemd-analyze verify`, e `make verify-units` falha se a exposição de alguma passar de 2,0. A exposição medida por `systemd-analyze security` é 0,4 no Shadow Mode, no backup e no painel, 1,1 na API de revisão e 1,2 no heartbeat. Antes de liberar, rode no FX-6300:

```sh
for unit in /etc/systemd/system/prometheus-*.service; do
  sudo systemd-analyze security "$(basename "$unit")" | tail -1
done
systemctl list-timers 'prometheus-*'
```

Este runbook foi executado de ponta a ponta como root num Ubuntu 26.04 com systemd 259 (WSL), com dados sintéticos:
- **Instalação:** usuário de sistema, pastas e segredos gerados no host.
- **Unidades:** backup com exercício e contenção, painel, Shadow Mode e `serve-review`, que respondeu 400 a um envelope inválido.
- **Heartbeat:** o filtro de IP barrou o controle apontado para loopback, e o listener não recebeu conexão.
- **Recuperação real:** parar, quarentena, verificação, restauração e religar, com o backup seguinte passando.

Ficaram fora o `tailscale serve`, o Grant e o hardware do FX-6300. Uma falha com `status=31/SYS` ou `226/NAMESPACE` no journal indica que o kernel ou o systemd do host precisa de ajuste. Nesse caso, registre a syscall negada antes de afrouxar qualquer restrição.
