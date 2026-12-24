# 🛡️ DeepSeidon

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/OpenRouter-DeepSeek-6E56CF?style=for-the-badge&logo=openai&logoColor=white" alt="OpenRouter">
  <img src="https://img.shields.io/badge/Uso-Ético-2ecc71?style=for-the-badge" alt="Uso Ético">
  <img src="https://img.shields.io/badge/Versão-1.0.0-4fc3f7?style=for-the-badge" alt="Versão">
</p>

<p align="center">
  <b>Scanner de vulnerabilidades web com IA para testes éticos e autorizados.</b><br>
  <i>Descubra. Corrija. Proteja.</i>
</p>

---

## 📋 Sumário

- [Visão geral](#-visão-geral)
- [Aviso legal](#️-aviso-legal)
- [Funcionalidades](#-funcionalidades)
- [Vulnerabilidades capturadas](#-vulnerabilidades-capturadas)
- [Parâmetros e configuração](#️-parâmetros-e-configuração)
- [Instalação](#-instalação)
- [Uso](#-uso)
- [Pipeline do scan](#-pipeline-do-scan)
- [Estrutura do projeto](#-estrutura-do-projeto)
- [FAQ](#-faq)
- [Licença](#-licença)

---

## 🔎 Visão geral

**DeepSeidon** é uma ferramenta de segurança ofensiva **ética** que automatiza a descoberta de vulnerabilidades em websites. Ela combina um catálogo base de payloads com geração dinâmica via IA (OpenRouter/DeepSeek), valida cada achado com baseline e score de confiança, e gera um relatório HTML completo com recomendações de correção.

| Característica | Descrição |
|---|---|
| 🎯 **Alvo** | URL única (query string injetável) |
| 🤖 **IA** | DeepSeek via OpenRouter (120–150 payloads por alvo) |
| 🧪 **Validação** | Baseline + 2ª passada + Confidence Score (0–100) |
| 🛡️ **Defesa** | Detecção de WAF + backoff exponencial |
| 📝 **Saída** | Relatório HTML com Chart.js, filtros e remediação |
| 🖥️ **Interface** | Terminal colorido com banner e progresso em tempo real |

---

## ⚠️ Aviso legal

> **USO ÉTICO OBRIGATÓRIO**
>
> Esta ferramenta foi criada **exclusivamente** para:
> - **Descobrir e corrigir vulnerabilidades** em websites próprios ou em alvos com **autorização formal por escrito**;
> - Fins **educacionais** e de **pesquisa em segurança**;
> - Testes em ambientes de laboratório/homologação.
>
> **É proibido** usar contra sistemas de terceiros sem autorização. O uso indevido é crime (no Brasil, Lei 12.737/2012 — Lei Carolina Dieckmann — e Marco Civil da Internet).
>
> O autor **não se responsabiliza** por uso indevido. Ao executar esta ferramenta, você assume total responsabilidade legal pelas suas ações.

---

## ✨ Funcionalidades

- 🎯 Recebe uma **URL alvo** e executa um scan automatizado de vulnerabilidades web.
- 🤖 Consulta uma **IA (DeepSeek via OpenRouter)** para gerar **120–150 payloads não destrutivos** por alvo.
- 📊 Captura um **baseline** (3 chamadas) para comparar respostas e reduzir falsos positivos.
- 🧪 Executa **testes ativos** e faz uma **2ª passada** com variações de encoding para confirmar achados.
- 🛡️ Detecta **WAF** (Cloudflare, Akamai, AWS WAF, Sucuri, Imperva) e aplica **backoff exponencial** em bloqueios.
- 🧮 Calcula um **Confidence Score (0–100)** para classificar cada achado como **Confirmado**, **Suspeito** ou **Rejeitado**.
- 📝 Gera um **relatório HTML** moderno (com gráfico Chart.js, filtros por severidade e recomendações de correção geradas por IA).
- 🖥️ Interface de terminal colorida com banner e progresso em tempo real.

---

## 🔍 Vulnerabilidades capturadas

A tabela abaixo lista **tudo o que o scanner detecta**, com severidade, CWE/CVE de referência e como a detecção funciona.

### Injeções e execução

| # | Tipo | Descrição | Severidade | CWE | Como detecta |
|---|------|-----------|:----------:|-----|--------------|
| 1 | **XSS Refletido** | Injeção de script em múltiplos contextos (`<script>`, quebra de atributo, `img onerror`, `svg onload`, `javascript:` URI, `body onload`, `iframe`) | MID | CWE-79 | Payload refletido no corpo **e** ausente no baseline (evita falso positivo estrutural) |
| 2 | **SQL Injection** | Error-based, boolean-based, union-based, time-based leve (`SLEEP`) e bypass de login (`admin'--`) | HIGH | CWE-89 | Match de erros SQL conhecidos (MySQL, PostgreSQL, SQLite, Oracle) ou atraso > 1.5× do baseline |
| 3 | **Command Injection** | Injeção de comandos leve via `;` e `\|` | HIGH | CWE-78 | Token único (`aura<hex>`) refletido no corpo — prova execução, não reflexão |
| 4 | **SSTI leve** | Template injection básico (`{{7*7}}`) | LOW | CWE-94 | Payload refletido fora do baseline |
| 5 | **CRLF Injection** | Injeção de headers via `%0d%0a` | MID | CWE-93 | Header `Set-Cookie: teste=1` injetado na resposta |

### Acesso a arquivos e requisições

| # | Tipo | Descrição | Severidade | CWE | Como detecta |
|---|------|-----------|:----------:|-----|--------------|
| 6 | **Path Traversal** | Leitura de `/etc/passwd` (Unix) e `win.ini` (Windows), incluindo bypass `....//` e URL-encoded | HIGH | CWE-22 | Assinatura `root:x:` ou `[extensions]...16-bit app support` no corpo, ausente no baseline |
| 7 | **SSRF** | Server-Side Request Forgery para `localhost` e metadata cloud (`169.254.169.254`) | MID/HIGH | CWE-918 | Resposta contém `meta-data`, `ami-id` ou `security-credentials` |
| 8 | **Open Redirect** | Redirecionamento para domínio externo via `//`, `https://`, `/\`, `///` | MID | CWE-601 | `Location` muda em relação ao baseline e aponta para `example.com` ou `//` |

### Configuração e headers

| # | Tipo | Descrição | Severidade | CWE | Como detecta |
|---|------|-----------|:----------:|-----|--------------|
| 9 | **CSP ausente** | Sem `Content-Security-Policy` | MID | CWE-1021 | Checagem passiva de headers |
| 10 | **X-Frame-Options ausente** | Risco de clickjacking | LOW | CWE-1021 | Checagem passiva de headers |
| 11 | **HSTS ausente** | Sem `Strict-Transport-Security` em HTTPS | LOW | CWE-319 | Checagem passiva de headers |
| 12 | **X-Content-Type-Options ausente** | Sem `nosniff` | LOW | CWE-79 | Checagem passiva de headers |
| 13 | **Referrer-Policy ausente** | Vazamento de referrer | LOW | CWE-200 | Checagem passiva de headers |
| 14 | **Permissions-Policy ausente** | Sem restrição de APIs do browser | LOW | CWE-200 | Checagem passiva de headers |
| 15 | **Server header exposto** | Versão/tecnologia do servidor revelada | LOW | CWE-200 | Checagem passiva de headers |

### Detecção de defesa

| # | Item | Descrição |
|---|------|-----------|
| 16 | **WAF Detection** | Identifica Cloudflare, Akamai, AWS WAF, Sucuri e Imperva por headers e páginas de challenge; reduz o score de confiança em −25 quando ativo |

---

## ⚙️ Parâmetros e configuração

### 1. Parâmetros de execução

O DeepSeidon recebe a URL alvo por **argumento de linha de comando** ou por **input interativo**:

```bash
# Via argumento (recomendado)
python main.py https://seu-site.com

# Via input interativo
python main.py
# → URL do alvo: https://seu-site.com
```

| Parâmetro | Obrigatório | Descrição | Exemplo |
|-----------|:-----------:|-----------|---------|
| `url` (argv[1]) | Não | URL do alvo a ser escaneado. Se omitida, o script pergunta interativamente. Se não tiver protocolo, `https://` é adicionado automaticamente. | `https://exemplo.com` |

> ⚠️ **Não há flags de linha de comando** (tipo `--url`, `--timeout`). Todos os demais parâmetros são configurados no topo do `main.py` ou no `config.json`.

### 2. `config.json` — chave da API

Na primeira execução, o script solicita sua **chave API do OpenRouter** e a salva em `config.json`:

```json
{
  "api_key": "sk-or-v1-xxxxxxxxxxxxxxxxxxxxxxxx"
}
```

| Campo | Descrição |
|-------|-----------|
| `api_key` | Chave da API do OpenRouter. Obtenha em **https://openrouter.ai/keys** |

> 🔐 **Nunca comite o `config.json` no Git.** Adicione-o ao `.gitignore`.

### 3. Constantes configuráveis no `main.py`

Todas as configurações de comportamento ficam no bloco `# ===== CONFIG =====` no topo do arquivo:

| Constante | Valor padrão | Descrição |
|-----------|--------------|-----------|
| `CONFIG_FILE` | `"config.json"` | Nome do arquivo que guarda a API key |
| `API_URL` | `"https://openrouter.ai/api/v1/chat/completions"` | Endpoint do OpenRouter |
| `MODELO` | `"deepseek/deepseek-v4.1-flash-1214"` | Modelo de IA usado para gerar payloads e recomendações |
| `PASTA_RELATORIOS` | `"relatorios"` | Pasta onde os relatórios HTML são salvos |
| `DELAY_ENTRE_REQUESTS` | `0.25` (segundos) | Pausa entre cada requisição (evita sobrecarga no alvo) |
| `TIMEOUT_HTTP` | `15` (segundos) | Timeout de cada requisição HTTP |
| `USER_AGENT` | Chrome 120 no Windows | User-Agent usado nas requisições |

**Exemplo de ajuste para alvos mais lentos ou com WAF agressivo:**

```python
DELAY_ENTRE_REQUESTS = 1.0   # aumenta pausa entre requests
TIMEOUT_HTTP = 30            # aumenta timeout
```

### 4. Parâmetros de detecção e confiança

| Parâmetro | Onde fica | Descrição |
|-----------|-----------|-----------|
| `n=3` | `Baseline.capturar(..., n=3)` | Número de chamadas para capturar o baseline (usa mediana do tempo) |
| `HEADERS_RELEVANTES` | `main.py` | Headers comparados entre baseline e resposta de payload: `content-type`, `content-length`, `location`, `set-cookie`, `server`, `x-powered-by`, `content-encoding` |
| `PADROES_ERRO` | `main.py` | Regex de assinaturas de erro por CWE (SQL, XSS, traversal, command injection, SSRF) |
| `PAGINAS_CHALLENGE` | `main.py` | Regex de páginas de bloqueio WAF (Cloudflare, Akamai, Incapsula, etc.) |
| `WAF_HEADERS` | `main.py` | Headers que identificam WAF: `cf-ray`, `x-akamai-transformed`, `x-amzn-requestid`, `x-sucuri-id`, `x-iinfo` |
| `ERROS_SQL` | `main.py` | Lista de strings de erro SQL procuradas no corpo |
| `variacoes_de_encoding()` | `main.py` | Gera variações do payload para a 2ª passada de confirmação |
| `calcular_confianca()` | `main.py` | Regras do score: detecções (+20 cada, máx 2), match de padrão (+40), divergência vs baseline (+20 cada, máx 2), consistência ≥2 detecções (+30), WAF (−25) |
| Thresholds de confiança | `calcular_confianca()` | `score >= 70` → **CONFIRMED**; `score >= 35` → **SUSPECTED**; `< 35` → **REJECTED** |

### 5. Parâmetros de saída

| Item | Descrição |
|------|-----------|
| Pasta de saída | `relatorios/` (criada automaticamente) |
| Nome do arquivo | `relatorioDDMMYYYY.html` (ex.: `relatorio23122026.html`) |
| Abertura automática | O relatório é aberto no navegador padrão ao final |
| Conteúdo do relatório | Gráfico doughnut (Chart.js), cards de severidade, medidor de risco, tabela filtrável por HIGH/MID/LOW, recomendações geradas por IA, data/hora e URL alvo |

---

## 🚀 Instalação

### Pré-requisitos

- **Python 3.10+** (usa `dataclasses`, `enum`, type hints modernos)
- Conta no **OpenRouter** com chave API

### Passo a passo

```bash
# 1. Clone o repositório
git clone https://github.com/OnlyLammers/DeepSeidon.git
cd DeepSeidon

# 2. (Recomendado) Crie um ambiente virtual
python -m venv venv
source venv/bin/activate      # Linux/macOS
# venv\Scripts\activate       # Windows

# 3. Instale as dependências
pip install requests

# 4. Execute (a chave API será solicitada na primeira vez)
python main.py https://alvo-autorizado.com
```

---

## 💻 Uso

### Exemplo de execução

```bash
$ python main.py https://teste.seudominio.com

[*] Alvo: https://teste.seudominio.com
[!] WAF detectado: Cloudflare — confiança reduzida
[*] Capturando baseline (3 chamadas)...
[✓] Baseline: HTTP 200, 4821B, 132ms
[*] Pedindo payloads à IA...
[✓] IA gerou 137 payloads
[*] Total de payloads a testar: 167
[*] Checagens passivas de headers...
[1/167] XSS — XSS tag script ... CONFIRMADO (score 90)
...
[✓] Relatório salvo em 'relatorios/relatorio23122026.html'
```

### Interpretando o relatório

| Campo | Significado |
|-------|-------------|
| **Severidade** | `HIGH` / `MID` / `LOW` — impacto potencial do achado |
| **Confiança** | `Confirmado` (score ≥ 70) ou `Suspeito` (score 35–69) |
| **CVE/CWE** | Referência da fraqueza/vulnerabilidade |
| **Tipo** | Categoria do teste (XSS, SQLi, Path Traversal, etc.) |
| **Detalhe** | Evidência capturada (URL, header, trecho de resposta) |
| **Recomendação** | Ação de correção gerada por IA |

---

## 🧠 Pipeline do scan

```
┌─────────────────┐
│ 1. Detecção WAF │ ← passiva (headers/challenge) + ativa (payload óbvio)
└────────┬────────┘
         ▼
┌─────────────────┐
│ 2. Baseline     │ ← 3 chamadas GET, mediana de tempo, hash do corpo
└────────┬────────┘
         ▼
┌─────────────────┐
│ 3. Payloads IA  │ ← 120–150 via DeepSeek + catálogo base (~30)
└────────┬────────┘
         ▼
┌─────────────────┐
│ 4. Headers      │ ← checagens passivas (CSP, XFO, HSTS, etc.)
└────────┬────────┘
         ▼
┌─────────────────┐
│ 5. Testes ativos│ ← injeção no 1º parâmetro (?q= fallback)
└────────┬────────┘
         ▼
┌─────────────────┐
│ 6. 2ª passada   │ ← variações de encoding confirmam o achado
└────────┬────────┘
         ▼
┌─────────────────┐
│ 7. Score        │ ← 0–100 aditivo com penalidade de WAF
└────────┬────────┘
         ▼
┌─────────────────┐
│ 8. Relatório    │ ← IA gera remediação; HTML montado e aberto
└─────────────────┘
```

---

## 📁 Estrutura do projeto

```
DeepSeidon/
├── main.py                  # Código principal do scanner
├── config.json              # Chave API do OpenRouter (NÃO comitar)
├── relatorios/              # Relatórios HTML gerados
│   └── relatorioDDMMYYYY.html
└── README.md
```

---

## ❓ FAQ

<details>
<summary><b>Preciso de chave API paga?</b></summary>
O OpenRouter oferece créditos gratuitos limitados. Para uso intenso, verifique os preços do modelo escolhido em openrouter.ai.
</details>

<details>
<summary><b>O scanner funciona em qualquer URL?</b></summary>
Ele injeta payloads no <b>primeiro parâmetro de query string</b> da URL. Alvos sem parâmetros recebem <code>?q=payload</code>. Não faz crawling nem descoberta de endpoints.
</details>

<details>
<summary><b>Por que alguns achados saem como "Suspeito"?</b></summary>
O score de confiança é reduzido quando há WAF ativo, quando só uma detecção ocorreu ou quando não há divergência significativa vs baseline. Achados "Suspeitos" merecem verificação manual.
</details>

<details>
<summary><b>O relatório é seguro para compartilhar?</b></summary>
Ele contém a URL alvo e evidências (trechos de resposta). Revise antes de compartilhar externamente.
</details>

<details>
<summary><b>Posso rodar em CI/CD?</b></summary>
Sim, mas o script é interativo no final (<code>input("Pressione ENTER...")</code>). Para automação, remova essa linha ou envolva com <code>echo | python main.py ...</code>.
</details>

---

## 📄 Licença

Projeto distribuído para fins **educacionais e éticos**. Consulte o repositório para a licença aplicável.

---

<p align="center">
  <b>DeepSeidon</b> — descubra, corrija, proteja. 🛡️
</p>
