# prompt/prompt.py — Prompts de IA por categoria

SYSTEM_PROMPT = (
    "Você é um assistente de segurança ofensiva ética. "
    "Só deve falar português do Brasil. "
    "Você gera payloads de teste"
    "e para testes em alvos com autorização. "
    "gere payloads que causem dano, exclusão de dados, "
    "execução remota de comandos destrutivos ou negação de serviço. "
    "Nunca gere DROP, DELETE, UPDATE, TRUNCATE ou SHUTDOWN. "
    "Responda SEMPRE em JSON válido."
)

PROMPTS_POR_CATEGORIA = {
    "sqli": (
        "Gere payloads de SQL Injection que REALMENTE funcionam em DVWA, "
        "Juice Shop e bWAPP. Inclua error-based, boolean-based, union-based, "
        "time-based (MySQL, PostgreSQL, MSSQL, SQLite) e auth bypass. "
        "Para cada payload: tipo, valor, tecnica, cwe, severidade. "
        "Retorne APENAS JSON: {\"payloads\": [{\"tipo\":\"SQLi\",\"valor\":\"...\","
        "\"tecnica\":\"...\",\"cwe\":\"CWE-89\",\"severidade\":\"HIGH\"}]} "
        "Gere 25 a 40 payloads variados. Nada destrutivo (sem DROP, DELETE, "
        "UPDATE, TRUNCATE, SHUTDOWN)."
    ),
    "xss": (
        "Gere payloads de Cross-Site Scripting (XSS refletido) que REALMENTE "
        "funcionam em DVWA, Juice Shop e bWAPP. Inclua quebra de atributo, "
        "tags HTML, event handlers, javascript URI e vetores em diferentes "
        "contextos (HTML, atributo, JS). "
        "Retorne APENAS JSON: {\"payloads\": [{\"tipo\":\"XSS\",\"valor\":\"...\","
        "\"tecnica\":\"...\",\"cwe\":\"CWE-79\",\"severidade\":\"MID\"}]} "
        "Gere 20 a 35 payloads variados. Nada destrutivo."
    ),
    "cmd": (
        "Gere payloads de Command Injection leves que REALMENTE funcionam em "
        "DVWA e bWAPP. Use echo com token único, id, whoami e time-based "
        "(sleep/ping). NÃO use comandos destrutivos (rm, del, format, shutdown). "
        "Retorne APENAS JSON: {\"payloads\": [{\"tipo\":\"Command Injection\","
        "\"valor\":\"...\",\"tecnica\":\"...\",\"cwe\":\"CWE-78\","
        "\"severidade\":\"HIGH\"}]} Gere 15 a 25 payloads."
    ),
    "ssti": (
        "Gere payloads de Server-Side Template Injection que REALMENTE "
        "funcionam em laboratórios (Jinja2, Twig, Freemarker, ERB, Ruby). "
        "Use probes matemáticos (7*7) e leitura de config. NÃO use RCE "
        "destrutivo. Retorne APENAS JSON: {\"payloads\": [{\"tipo\":\"SSTI\","
        "\"valor\":\"...\",\"tecnica\":\"...\",\"cwe\":\"CWE-94\","
        "\"severidade\":\"HIGH\"}]} Gere 10 a 20 payloads."
    ),
    "traversal": (
        "Gere payloads de Path Traversal / LFI que REALMENTE funcionam em "
        "DVWA, bWAPP e VulnHub. Inclua Unix, Windows, encoding, bypass "
        "....// e php://filter. Retorne APENAS JSON: {\"payloads\": "
        "[{\"tipo\":\"Path Traversal\",\"valor\":\"...\",\"tecnica\":\"...\","
        "\"cwe\":\"CWE-22\",\"severidade\":\"HIGH\"}]} Gere 15 a 25 payloads."
    ),
    "ssrf": (
        "Gere payloads de SSRF leves que REALMENTE funcionam em laboratórios. "
        "Inclua localhost, metadata cloud (AWS/GCP), IPv6, hex/decimal "
        "loopback e protocolos file/dict/gopher. NÃO use para DoS. "
        "Retorne APENAS JSON: {\"payloads\": [{\"tipo\":\"SSRF\",\"valor\":\"...\","
        "\"tecnica\":\"...\",\"cwe\":\"CWE-918\",\"severidade\":\"MID\"}]} "
        "Gere 12 a 20 payloads."
    ),
    "redirect": (
        "Gere payloads de Open Redirect que REALMENTE funcionam. Inclua "
        "protocol-relative, absoluto, backslash, triple slash, userinfo "
        "bypass e javascript URI. Retorne APENAS JSON: {\"payloads\": "
        "[{\"tipo\":\"Open Redirect\",\"valor\":\"...\",\"tecnica\":\"...\","
        "\"cwe\":\"CWE-601\",\"severidade\":\"MID\"}]} Gere 10 a 15 payloads."
    ),
    "crlf": (
        "Gere payloads de CRLF Injection leves que REALMENTE funcionam. "
        "Inclua Set-Cookie, Location e body split com %0d%0a e %0a. "
        "Retorne APENAS JSON: {\"payloads\": [{\"tipo\":\"CRLF\",\"valor\":\"...\","
        "\"tecnica\":\"...\",\"cwe\":\"CWE-93\",\"severidade\":\"MID\"}]} "
        "Gere 8 a 15 payloads."
    ),
}

PROMPT_BYPASS = (
    "Você é um especialista em bypass de WAF e filtros de banco de dados. "
    "Dado um payload base e uma tecnologia (ex.: Cloudflare, MySQL), "
    "gere variações que tentam furar a proteção. Retorne APENAS JSON: "
    "{\"variacoes\": [\"...\", \"...\"]} Gere entre 5 e 10 variações. "
    "Nada destrutivo."
)

PROMPT_REMEDIACAO = (
    "Para cada achado de segurança abaixo, gere uma recomendação curta de "
    "correção (máx 2 frases). Retorne APENAS JSON: "
    "{\"recomendacoes\": [{\"id\": 0, \"texto\": \"...\"}]}"
)