# Redmi Note 10 com Termux

1. Instale Termux e Termux:Boot do F-Droid, ambos da mesma origem de assinatura. Abra cada app uma vez. Em MIUI ou HyperOS, permita inicialização automática quando disponível e retire o Termux da otimização de bateria quando o telefone oferecer essa opção. Os nomes dos menus variam por firmware. [Termux:Boot](https://github.com/termux/termux-boot)
2. Instale Tailscale Android, registre o telefone na tailnet e confira identidade e postura no console. Antes de ativar uma API no worker, restrinja o Grant ao usuário autenticado com postura do telefone, destino `tag:prometheus-worker` e porta `tcp:8443` reservada ao controle. Teste que TCP 22 e portas de dados permanecem inacessíveis ao telefone. Grants são cumulativos, então revise regras mais amplas que atinjam o mesmo worker. Mantenha autenticação própria na API. [Tailscale Grants](https://tailscale.com/docs/features/access-control/grants)
3. Ative a VPN sempre ativa do Tailscale no Android, sem bloquear conexões fora da VPN.

No arquivo de política da tailnet, configure `posture:prometheus-note10` com um atributo de inventário exclusivo do telefone e disponibilize `tag:prometheus-worker` apenas a administradores. Adicione esta entrada a `grants` após substituir o e-mail pelo usuário cadastrado. Valide o dispositivo correto, outro Android da mesma conta e uma conta distinta antes de publicar a política.

```json
{
  "src": ["operador@example.com"],
  "srcPosture": ["posture:prometheus-note10"],
  "dst": ["tag:prometheus-worker"],
  "ip": ["tcp:8443"]
}
```

## Build no Termux

Compile no próprio telefone. O binário ARM64 musl estático da Build Factory sobe e responde `/healthz`, mas procura o DNS em `/etc/resolv.conf`, que o Android não tem. Por isso ele não encontra o Telegram nem o worker pelo nome. O build nativo usa o DNS do Android.

```sh
pkg upgrade
pkg install git rust clang
git clone https://github.com/F3rreir4L19/prometheus "$HOME/prometheus"
cd "$HOME/prometheus"
termux-wake-lock
cargo build --release --locked -j 4 -p prometheus-control
install -d -m 0700 "$HOME/bin"
install -m 0700 target/release/prometheus-control "$HOME/bin/prometheus-control"
"$HOME/bin/prometheus-control"
```

Sem subcomando, o processo imprime `prometheus-control: offline bootstrap` e sai. Para atualizar, rode `git pull --ff-only` e repita o build e a instalação. Com o telefone na tomada, o primeiro build leva alguns minutos. Se o SSH cair durante o build, repita o comando: o Cargo continua de onde parou.

## Configuração

As variáveis ficam em `~/.config/prometheus/control.env`, com modo `0600`, no armazenamento privado do Termux. Gere as chaves no telefone e nunca as cole em chat, ticket ou linha de comando.

| Variável | Uso |
|---|---|
| `PROMETHEUS_WORKER_ID`, `PROMETHEUS_CONTROL_KEY_ID`, `PROMETHEUS_CONTROL_KEY` | Iguais às do `control.env` do worker |
| `PROMETHEUS_TELEGRAM_TOKEN`, `PROMETHEUS_TELEGRAM_CHAT_ID` | Avisos no Telegram |
| `PROMETHEUS_WORKER_EVENTS_URL` | Origem HTTPS do worker na tailnet, por exemplo `https://<worker>.<tailnet>.ts.net:8443` |

Com `PROMETHEUS_WORKER_EVENTS_URL`, o controle busca os eventos no worker a cada 10 s ([ADR 0016](../adr/0016-phone-collects-worker-events.md)). O telefone não abre porta na tailnet.

## Inicialização com o telefone

Grave o script abaixo em `~/.termux/boot/10-prometheus` com modo `0700`:

```sh
#!/data/data/com.termux/files/usr/bin/sh
set -eu
umask 077
termux-wake-lock
set -a
. "$HOME/.config/prometheus/control.env"
set +a
LOG="$HOME/prometheus-control.log"
echo "inicio: $(date)" >> "$LOG"
( while true; do date > "$HOME/prometheus-vivo"; sleep 30; done ) &
while true; do
  code=0
  "$HOME/bin/prometheus-control" serve >> "$LOG" 2>&1 || code=$?
  echo "reinicio (codigo $code): $(date)" >> "$LOG"
  sleep 10
done
```

O script lê as variáveis só ao iniciar. Depois de mudar o `control.env`, reinicie o telefone. Na MIUI, deixe Termux e Termux:Boot com início automático e bateria sem restrições, e trave o Termux nos apps recentes. Fechar o Termux por ali encerra o controle.

Reinicie, desbloqueie e, depois de 15 minutos com a tela apagada e fora da tomada, confira:

```sh
date; cat ~/prometheus-control.log ~/prometheus-vivo
curl -sS -i http://127.0.0.1:8765/healthz
```

`prometheus-vivo` deve ter menos de um minuto. Uma hora antiga, sem linha `reinicio`, indica que o Android encerrou o Termux. `Prometheus worker heartbeat expired` é esperado enquanto o worker não estiver acessível.

**Testado em 2026-12-19** num aparelho com Android 12 e MIUI 14: build nativo com Rust 1.100.1, início pelo Termux:Boot, 1h31 seguida em execução e aviso entregue pelo Telegram. A busca de eventos pela tailnet ainda não foi testada no aparelho.

## Revisão humana pelo Telegram (M5)

No controle, além das variáveis de heartbeat e do Telegram, defina `PROMETHEUS_REVIEW_KEY_ID`, `PROMETHEUS_REVIEW_KEY` (32 bytes ou mais, diferente da chave de heartbeat), `PROMETHEUS_REVIEWERS` (`id:usuário_telegram:chat`, separados por vírgula) e `PROMETHEUS_WORKER_REVIEW_URL` (a URL HTTPS do proxy da tailnet que publica o `serve-review` do worker). No worker, defina a mesma chave de revisão e rode `prometheus-worker serve-review --db <banco> --reviewers <reviewers.yaml>`, que escuta em `127.0.0.1:8766`. Publique essa porta somente pelo proxy restrito do Grant acima. O arquivo `reviewers.yaml` do worker lista os mesmos IDs e chats: `reviewers: [{ id: analyst-1, chat_id: -1001 }]`.
