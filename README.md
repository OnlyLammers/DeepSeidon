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

