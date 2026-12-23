# DeepSeidon

Scanner de vulnerabilidades web em Python, assistido por IA, para **estudo e testes em alvos com autorização**. Ele envia payloads de teste que procuram ser não destrutivos, compara as respostas com uma resposta "normal" (baseline), pontua a confiança de cada achado e gera um relatório HTML.

> **Aviso:** testar sistemas sem autorização é crime no Brasil (art. 154-A do Código Penal, entre outros). Use só em sistemas seus ou com permissão por escrito. Prefira ambientes de laboratório: mesmo um payload como `' OR 1=1--` pode alterar dados se cair em uma operação de escrita.

## Requisitos e instalação

- Python 3.10 ou mais novo
- Chave do [OpenRouter](https://openrouter.ai/keys) (dispensada com `--sem-ia`)

```bash
git clone https://github.com/OnlyLammers/DeepSeidon.git
cd DeepSeidon
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Uso

```bash
python main.py                                   # pergunta a URL
python main.py "http://localhost:8080/?id=1"     # URL direta
python main.py --sem-ia "http://localhost:8080"  # só o catálogo local
```

Sem `http://` ou `https://`, o programa assume `https://`.

### Chave da API

Ordem de busca: variável `OPENROUTER_API_KEY`, arquivo `config.json`, pergunta no terminal. O `config.json` guarda a chave **em texto puro**, com permissão `600` em Linux/macOS (no Windows essa permissão não restringe o acesso). Ele está no `.gitignore`. A variável de ambiente evita gravar a chave em disco pelo programa.

## Como funciona

1. **WAF:** procura cabeçalhos e páginas de bloqueio conhecidas; se não achar, envia uma sonda XSS.
2. **Baseline:** 3 requisições; usa a resposta de tempo mediano.
3. **Payloads:** catálogo local (`CATALOGO_BASE`) mais, opcionalmente, payloads gerados pela IA e filtrados.
4. **Cabeçalhos:** checagem passiva de cabeçalhos de segurança.
5. **Testes:** cada payload vai para o primeiro parâmetro da URL (ou `q`, se não houver). Path Traversal usa o caminho da URL.
6. **Confirmação:** se detectar algo, repete com variações de codificação.
7. **Saída:** resumo no terminal e relatório em `relatorios/`.

### Categorias

| Categoria | CWE | Como detecta |
|---|---|---|
| XSS refletido (e SSTI leve) | 79 / 94 | payload devolvido literalmente |
| SQL Injection | 89 | mensagens de erro SQL ou atraso em payload com `SLEEP` |
| Open Redirect | 601 | `Location` apontando para fora |
| Path Traversal | 22 | assinatura de `/etc/passwd` ou `win.ini` |
| SSRF | 918 | termos de metadados de nuvem na resposta |
| CRLF | 93 | cookie injetado |
| Command Injection | 78 | token único presente na resposta |
| Cabeçalhos | vários | CSP, HSTS, X-Frame-Options, nosniff etc. |

### Pontuação de confiança (0 a 100)

| Critério | Pontos |
|---|---|
| Cada detecção (máx. 2) | +20 |
| Padrão de erro conhecido na resposta | +40 |
| Diferença significativa do baseline (máx. 2) | +20 cada |
| Duas ou mais detecções | +30 |
| WAF detectado | -25 |

`>= 70` confirmado, `35 a 69` suspeito, abaixo disso descartado. "Confirmado" é uma heurística: **valide manualmente**.

## Estrutura do código (`main.py`)

| Parte | Responsabilidade |
|---|---|
| Configuração e `CATALOGO_BASE` | constantes, modelo de IA e payloads locais |
| `Baseline`, `Diff` | resposta de referência e comparação |
| `calcular_confianca` | pontuação |
| `detectar_waf_ativo`, `aplicar_backoff` | WAF e espera |
| `SessaoSegura` | limite de resposta e controle de redirects |
| `limpar`, `ocultar_url`, `validar_payloads` | proteção contra dados não confiáveis |
| `carregar_config` | chave da API |
| `pedir_payloads_ia`, `pedir_recomendacoes_ia` | integração com o OpenRouter |
| `testar_*`, `checar_headers`, `escanear` | testes |
| `gerar_relatorio_html`, `main` | relatório e linha de comando |

Ajustes no topo do arquivo: `MODELO`, `DELAY_ENTRE_REQUESTS`, `TIMEOUT_HTTP`, `MAX_CORPO`, `MAX_PAYLOADS_IA`.

## Privacidade

Com IA ativada, vão para o OpenRouter e o provedor do modelo: o domínio e o **caminho** da URL, e os achados (tipo, severidade, detalhe). Usuário/senha e valores de parâmetros em URLs são ocultados, mas segredos no caminho ou em cabeçalhos do alvo podem seguir. Para não enviar nada à IA, use `--sem-ia`.

O relatório contém detalhes sensíveis do alvo: não publique nem versione a pasta `relatorios/`.

## Limitações conhecidas (precisão da detecção)

- **Path Traversal:** o `requests` normaliza `../` antes de enviar, então parte dos payloads chega ao servidor já sem a travessia. Um resultado limpo não prova que o alvo é seguro.
- **CRLF:** o payload já codificado é codificado de novo (`%0d` vira `%250d`), e o teste tende a não detectar.
- **SSRF:** se a página só repetir o payload, a palavra `meta-data` gera falso positivo.
- **SQLi:** termos genéricos como `syntax error` ou `postgresql` podem gerar falso positivo.
- **Sem baseline:** uma detecção isolada é descartada, apesar de a mensagem dizer que ficaria como suspeita.
- Não há rastreamento de páginas, login, nem teste de POST.

## Problemas comuns

| Sintoma | O que fazer |
|---|---|
| `Falha IA` | confira chave, saldo e o nome em `MODELO`; o catálogo local continua funcionando |
| Redirect para `www` não seguido | informe direto a URL final (o escopo é o mesmo host e porta) |
| Relatório não abre sozinho | abra o arquivo em `relatorios/` |

## Segurança e licença

Veja [SECURITY.md](SECURITY.md). Licença [MIT](LICENSE).
