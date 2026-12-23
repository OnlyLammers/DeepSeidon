# Segurança do DeepSeidon

## Auditoria de 22/12/2026

Escopo: `main.py` (commit `9d90d27`), revisão manual, `bandit` e `pip-audit`. A severidade é uma avaliação qualitativa. Isto não substitui um pentest independente.

| # | Severidade | Problema | CWE | Correção |
|---|---|---|---|---|
| 1 | Alta | URL do alvo inserida sem escape no relatório HTML (XSS) | 79 | todo dado externo passa por `html.escape`; CSP no relatório |
| 2 | Alta | Payloads gerados pela IA enviados ao alvo sem validação; a única barreira era o prompt | 20 | validação de formato, limite de quantidade/tamanho, bloqueio de comandos destrutivos; command injection só aceita `echo` |
| 3 | Média | URL completa (com senhas e tokens) enviada a terceiros | 200 | usuário/senha e parâmetros ocultados; opção `--sem-ia` |
| 4 | Média | Chave da API em texto puro, visível ao digitar, sem `.gitignore` | 312, 549 | `getpass`, variável de ambiente, permissão 600, `.gitignore` |
| 5 | Média | Script de CDN sem verificação de integridade no relatório | 829 | Chart.js removido; gráfico em CSS |
| 6 | Média | Resposta do alvo lida sem limite (esgotamento de memória) | 400 | teto de 2 MB, inclusive em redirects |
| 7 | Média | Redirects seguidos para hosts fora do alvo | 601 | só mesmo host e porta, sem rebaixar para HTTP |
| 8 | Baixa | Texto do alvo/IA impresso com sequências de controle | 150 | `limpar()` |
| 9 | Baixa | Relatório do mesmo dia sobrescrito e com permissão padrão | 732 | nome com data e hora, criação exclusiva, permissão 600 |
| 10 | Baixa | Dependências não declaradas | 1104 | `requirements.txt` |

Segredos no histórico: nenhuma chave encontrada nos 4 commits (busca por padrão de texto).

## Riscos que continuam

- O filtro de payloads é uma lista de bloqueio e pode ser contornado. Para controle total, use `--sem-ia`.
- Payloads do próprio catálogo podem ter efeito em operações de escrita. Teste em laboratório.
- A chave no `config.json` continua sem criptografia.
- Um servidor que envia a resposta muito lentamente ainda pode atrasar o scan.
- O `requests` usa proxies do ambiente e credenciais do `~/.netrc`, se existirem.
- `bandit` aponta dois `try/except/pass` de severidade baixa, mantidos.

## Como reportar uma falha

Não abra uma issue pública com detalhes exploráveis. Use a aba **Security → Report a vulnerability** do repositório (o dono precisa ativar o recurso nas configurações).
