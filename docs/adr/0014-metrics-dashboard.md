# ADR 0014 · Painel de métricas

**Status** Aceita para o M7c

O M7 pede um painel de métricas. A pessoa operadora precisa ver a fila de revisão, a saúde da coleta e o avanço dos achados sem abrir o banco. Às vezes ela vai abrir o painel no celular, fora do FX-6300.

## Decisão

1. **Só agregados.** `storage::dashboard_metrics` devolve contagens, horários e valores por programa e por coletor. Nenhum host, URL, título, texto de afirmação, ID de achado ou conteúdo de evidência sai por esse caminho, e os testes conferem isso no JSON e no HTML. Os IDs de programa e os nomes de coletor aparecem, porque o operador precisa deles e eles já seguem um contrato de identificador.
2. **Leitura consistente.** Todas as consultas rodam numa única transação de leitura, então os números vêm do mesmo estado do banco, sem tomar o lock de escrita.
3. **Um arquivo estático.** `prometheus-worker dashboard --db … --out painel.html` grava um HTML sem script e sem recurso externo, com `Content-Security-Policy: default-src 'none'`. A gravação é atômica, por um arquivo temporário exclusivo de cada execução e renomeação. Um `--out` que aponte para o banco, por outro caminho equivalente ou para os arquivos `-wal`, `-shm` e `-journal`, é recusado antes da leitura. `--format json` imprime as mesmas métricas para outras ferramentas.
4. **O que o painel mostra.**
   - **Número principal:** achados aguardando revisão humana, com a espera mais antiga.
   - **Indicadores:** programas com escopo ativo, ativos, observações na janela, achados corroborados por duas fontes, relatórios aguardando aprovação e gasto com modelos por moeda.
   - **Funil dos estados:** barras numa só cor, na ordem do domínio, com tabela equivalente.
   - **Tabelas:** programas e coletores, com status de escopo, espera e atualidade da coleta.
   - **Estado de apoio:** contagens de aprovações e tamanho do banco.
5. **Status nunca só por cor.** Cada status leva ícone e rótulo.
   - **Escopo:** ativo, expira em até 7 dias, ou expirado/inativo.
   - **Espera da revisão:** até 2 dias, até 7 dias, ou mais.
   - **Última observação do coletor:** até 1 dia, até 7 dias, ou mais (ou nunca).
6. **Leitura no celular.** As barras do funil são HTML e passam o nome para cima da barra em telas estreitas. As tabelas rolam dentro do próprio cartão. Os modos claro e escuro seguem a preferência do sistema, e a cor da série passou no validador de paleta nos dois modos.

## Consequências

- O painel não tem atualização própria. Um timer do systemd pode gerá-lo depois do backup diário. A cópia para o celular é feita pela pessoa operadora, porque o Tailscale fica restrito à API de controle.
- O gasto com modelos fica em zero até o M4 gravar `llm_calls`.
- As métricas de calibração da triagem entram no M7d (ADR 0015).
