# DeepSeidon

---

<img src="img/img.png">

---
<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/OpenRouter-DeepSeek-6E56CF?style=for-the-badge&logo=openai&logoColor=white" alt="OpenRouter">
  <img src="https://img.shields.io/badge/Uso-Ético-2ecc71?style=for-the-badge" alt="Uso Ético">
  <img src="https://img.shields.io/badge/Versão-1.0.0-4fc3f7?style=for-the-badge" alt="Versão">
</p>

---

# DeepSeidon

Scanner de segurança para aplicações web escrito em Python. O DeepSeidon executa verificações HTTP ativas, compara respostas com uma linha de base e gera um relatório HTML local com os resultados.

> Use o DeepSeidon somente em aplicações que você possui ou para as quais recebeu autorização explícita. As verificações enviam requisições ao alvo e podem ser registradas por sistemas de monitoramento.

## Recursos

- Verificações para SQL Injection, Cross-Site Scripting (XSS), Command Injection, SSTI, Path Traversal, SSRF, Open Redirect, CRLF Injection e cabeçalhos HTTP de segurança.
- Captura de linha de base HTTP antes dos testes.
- Detecção passiva de alguns WAFs e tecnologias de banco de dados por cabeçalhos e conteúdo de resposta.
- Relatório HTML responsivo com métricas, severidade, confiança, evidências e URLs testadas.
- Busca e filtros por severidade no relatório.
- Execução opcional de variações associadas a tecnologias detectadas.
- Geração opcional de payloads complementares por IA via OpenRouter.
- Seleção de módulos pela linha de comando.

Os resultados são indicadores para análise. Uma resposta diferente da linha de base pode decorrer do comportamento normal da aplicação, da rede ou da configuração do servidor. Revise as evidências antes de classificar um achado como confirmado.

## Requisitos

- Python 3.10 ou superior.
- Acesso de rede ao sistema que será testado.
- Dependência Python `requests`, instalada por `requirements.txt`.
- Opcional: uma chave da API OpenRouter para ativar payloads adicionais por IA.

## Instalação

Clone o repositório e entre na pasta do projeto:

```bash
git clone https://github.com/SEU-USUARIO/DeepSeidon.git
cd DeepSeidon
```

Crie e ative um ambiente virtual.

**Linux ou macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows PowerShell:**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Instale as dependências:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Início rápido

Execute os módulos padrão sem usar IA:

```bash
python main.py https://seu-sistema.example --no-ai
```

No Windows, use `py` no lugar de `python` se esse for o comando configurado:

```powershell
py main.py https://seu-sistema.example --no-ai
```

Se o endereço não começar com `http://` ou `https://`, o programa acrescenta `https://` automaticamente.

## Opções de linha de comando

```text
python main.py URL [--only MODULOS] [--bypass] [--no-ai] [--auth-file ARQUIVO]
```

| Opção | Descrição |
|---|---|
| `URL` | Endereço HTTP ou HTTPS da aplicação a avaliar. |
| `--only` | Executa somente os módulos indicados, separados por vírgulas. |
| `--bypass` | Executa as variações disponíveis para tecnologias detectadas, quando há achados. |
| `--no-ai` | Desativa a consulta ao OpenRouter e usa apenas os payloads incluídos no projeto. |
| `--auth-file` | Lê um arquivo de escopo/autorização e inclui seu texto no relatório HTML. |
| `-h`, `--help` | Exibe a ajuda da linha de comando. |

### Exemplos

Executar apenas SQLi, XSS e cabeçalhos, sem IA:

```bash
python main.py https://staging.seu-dominio.example --only sqli,xss,headers --no-ai
```

Executar os módulos padrão com as variações disponíveis:

```bash
python main.py https://staging.seu-dominio.example --no-ai --bypass
```

Executar um alvo com configuração de IA já disponível:

```bash
python main.py https://staging.seu-dominio.example
```

Registrar o escopo em um arquivo local:

```bash
python main.py https://staging.seu-dominio.example --no-ai --auth-file ./escopo.txt
```

O texto de `escopo.txt` é incorporado ao relatório. Não coloque senhas, tokens ou outros segredos nesse arquivo.

## Módulos

| Identificador | Verificação |
|---|---|
| `sqli` | SQL Injection |
| `xss` | Cross-Site Scripting |
| `cmd` | Command Injection |
| `ssti` | Server-Side Template Injection |
| `traversal` | Path Traversal |
| `ssrf` | Server-Side Request Forgery |
| `redirect` | Open Redirect |
| `crlf` | CRLF Injection |
| `headers` | Cabeçalhos HTTP de segurança e exposição do cabeçalho `Server` |

Use os identificadores exatamente como mostrados ao informar `--only`.

## Configuração opcional do OpenRouter

A IA é opcional. Para executar sem integração externa, use `--no-ai`.

Para ativar a IA, inicie o programa sem `--no-ai`. Na primeira execução, ele solicitará uma chave da API OpenRouter. A chave será gravada em `config.json`, localizado na pasta do projeto. Esse arquivo não deve ser enviado ao GitHub. O `.gitignore` incluído bloqueia esse arquivo, e cada usuário configura sua própria chave.

Mantenha `config.json` privado. A chave e os prompts são enviados ao OpenRouter para solicitar payloads complementares. Consulte as condições e a política de privacidade do provedor antes de usar essa integração.

## Relatórios

Ao terminar o scan, o DeepSeidon grava um arquivo HTML em `relatorios/`. A pasta é criada automaticamente. O relatório pode ser aberto em um navegador e contém:

- alvo e horário de geração;
- totais por severidade e quantidade de achados de alta confiança;
- detalhes de cada resultado, incluindo CWE, técnica, evidência, score e URL testada;
- resultados das variações executadas com `--bypass`;
- texto de escopo/autorização, caso `--auth-file` tenha sido usado.

Os relatórios podem conter URLs internas e evidências técnicas. Armazene-os e compartilhe-os conforme as regras de segurança da sua organização.

## Fluxo de execução

1. O programa normaliza a URL e carrega a configuração de IA, se habilitada.
2. Faz uma detecção passiva de alguns indicadores de WAF e banco de dados.
3. Captura até três respostas HTTP para formar a linha de base.
4. Executa os módulos selecionados usando requisições GET.
5. Compara as respostas com a linha de base e procura padrões definidos pelos módulos.
6. Exibe um resumo no terminal e grava o relatório HTML.

A linha de base e as heurísticas ajudam a organizar os resultados, mas não substituem validação manual. O scanner não autentica automaticamente em aplicações e trabalha com a URL e os parâmetros que os módulos conseguem testar.

## Segurança e escopo de teste

Antes de iniciar, confirme que o endereço e os sistemas alcançáveis estão dentro do escopo autorizado. Prefira ambientes de desenvolvimento ou homologação. Combine a execução com a equipe responsável para evitar alertas inesperados.

Alguns módulos enviam entradas de teste que podem gerar erros ou alterar a resposta observada. Evite executar contra produção sem aprovação e plano de monitoramento. Acompanhe os logs e interrompa a execução se houver impacto não previsto.

O usuário do programa é responsável por obter as autorizações necessárias e cumprir as leis, contratos e políticas aplicáveis. Os autores e distribuidores não autorizam o uso contra sistemas de terceiros sem permissão.

## Solução de problemas

### `ModuleNotFoundError: No module named 'requests'`

Ative o ambiente virtual e instale as dependências:

```bash
pip install -r requirements.txt
```

### Erro de conexão ou falha ao capturar a linha de base

Confirme que o host está acessível, que o endereço inclui o esquema correto e que DNS, proxy, firewall e certificado TLS permitem a conexão. O tempo limite HTTP é definido em `config.py`.

### A IA não está disponível

Use `--no-ai` para continuar sem a integração. Para usar IA, verifique a chave OpenRouter e a conectividade com o serviço. Não publique a chave no repositório.

### Nenhum achado apareceu

A ausência de resultados significa que os testes executados não registraram evidências compatíveis com as regras atuais. Isso não garante que a aplicação esteja livre de vulnerabilidades.

## Estrutura do projeto

```text
DeepSeidon/
├── ai/                 # Cliente opcional da API OpenRouter
├── bypass/             # Detecção e variações por tecnologia
├── img/                # Recursos visuais do projeto
├── prompt/             # Prompts usados pela integração de IA
├── relatorios/         # Relatórios HTML gerados localmente
├── report/             # Gerador dos relatórios
├── vuln/               # Módulos de verificação
├── config.py           # Configuração, cores e caminhos
├── main.py             # Interface CLI e orquestração
├── requirements.txt    # Dependências Python
├── README.md           # Documentação
└── LICENSE             # Licença MIT
```

## Contribuições

Contribuições são bem-vindas. Para propor uma alteração:

1. Abra uma issue descrevendo o problema ou a melhoria.
2. Crie uma branch para a alteração.
3. Mantenha os testes e o escopo limitados à mudança proposta.
4. Atualize a documentação quando a interface ou o comportamento mudar.
5. Abra um pull request com resumo, motivação e passos de validação.

Não inclua chaves de API, relatórios de clientes, dados pessoais ou alvos sem autorização em issues e pull requests.

## Licença

Este projeto é distribuído sob a licença MIT. Consulte o arquivo [`LICENSE`](LICENSE) para ver os termos completos.
