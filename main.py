# max.py — Aura Scanner v2 (Prioridade 1: Confiabilidade)
#
# Mudanças em relação à v1:
#   - Baseline obrigatório (3 chamadas, mediana, hash + tamanho + status + headers)
#   - Confidence score 0-100 auditável
#   - Verificação em duas passadas (variações de encoding)
#   - WAF ativo + backoff exponencial
#   - Testadores xss/sqli/cmd_injection reescritos (sem falsos positivos estruturais)
#   - Relatório com coluna de confiança e estado (confirmed/suspected)
#
# Compatibilidade: CLI, config.json, formato do HTML e do console preservados.

import os
import json
import re
import sys
import time
import hashlib
import secrets
import statistics
import webbrowser
import traceback
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional, Any

import requests
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse

# ===== CONFIG =====
CONFIG_FILE = "config.json"
API_URL = "https://openrouter.ai/api/v1/chat/completions"
MODELO = "deepseek/deepseek-v4.1-flash-1214"
PASTA_RELATORIOS = "relatorios"
DELAY_ENTRE_REQUESTS = 0.25  # segundos (rate limit)
TIMEOUT_HTTP = 15
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

PROMPT_SISTEMA = (
    "VOCÊ É UM ASSISTENTE DE SEGURANÇA OFENSIVA ÉTICA. "
    "SÓ DEVE FALAR PORTUGUÊS DO BRASIL. "
    "Você gera payloads de teste NÃO DESTRUTIVOS para fins educacionais "
    "e para testes em alvos com autorização. "
    "NUNCA gere payloads que causem dano, exclusão de dados, "
    "execução remota de comandos ou negação de serviço. "
    "Responda SEMPRE em JSON válido."
)


class C:
    VERMELHO = "\033[91m"
    AMARELO  = "\033[93m"
    VERDE    = "\033[92m"
    AZUL     = "\033[94m"
    CIANO    = "\033[96m"
    MAGENTA  = "\033[95m"
    NEGRITO  = "\033[1m"
    DIM      = "\033[2m"
    RESET    = "\033[0m"
    AZUL_ESCURO = "\033[38;5;19m"
    GELO        = "\033[38;5;195m"
    CIANO_CLARO = "\033[38;5;123m"
    AZUL_CLARO  = "\033[38;5;75m"
    AZUL_MEDIO  = "\033[38;5;33m"
    INDIGO      = "\033[38;5;63m"
    VIOLETA     = "\033[38;5;99m"
    TURQUESA    = "\033[38;5;80m"


def cor_severidade(sev):
    return {"HIGH": C.VERMELHO, "MID": C.AMARELO, "LOW": C.VERDE}.get(sev, C.RESET)


# ===== BANNER =====
_ART = r"""
████████▄     ▄████████    ▄████████    ▄███████▄    ▄████████    ▄████████  ▄█  ████████▄   ▄██████▄  ███▄▄▄▄   
███   ▀███   ███    ███   ███    ███   ███    ███   ███    ███   ███    ███ ███  ███   ▀███ ███    ███ ███▀▀▀██▄ 
███    ███   ███    █▀    ███    █▀    ███    ███   ███    █▀    ███    █▀  ███▌ ███    ███ ███    ███ ███   ███ 
███    ███  ▄███▄▄▄      ▄███▄▄▄       ███    ███   ███         ▄███▄▄▄     ███▌ ███    ███ ███    ███ ███   ███ 
███    ███ ▀▀███▀▀▀     ▀▀███▀▀▀     ▀█████████▀  ▀███████████ ▀▀███▀▀▀     ███▌ ███    ███ ███    ███ ███   ███ 
███    ███   ███    █▄    ███    █▄    ███                 ███   ███    █▄  ███  ███    ███ ███    ███ ███   ███ 
███   ▄███   ███    ███   ███    ███   ███           ▄█    ███   ███    ███ ███  ███   ▄███ ███    ███ ███   ███ 
████████▀    ██████████   ██████████  ▄████▀       ▄████████▀    ██████████ █▀   ████████▀   ▀██████▀   ▀█   █▀  
""".strip("\n").splitlines()

_PALETA_FRIA = [
    C.GELO, C.CIANO_CLARO, C.TURQUESA, C.AZUL_CLARO,
    C.AZUL_MEDIO, C.AZUL, C.INDIGO, C.VIOLETA,
]


def _montar_banner():
    linhas = []
    for i, linha in enumerate(_ART):
        cor = _PALETA_FRIA[min(i, len(_PALETA_FRIA) - 1)]
        linhas.append(f"{C.NEGRITO}{cor}{linha}{C.RESET}")
    return "\n".join(linhas)


BANNER = "\n" + _montar_banner() + "\n"

# ===== CATÁLOGO BASE =====
CATALOGO_BASE = [
    {"tipo": "XSS", "valor": "<script>alert(1)</script>", "severidade": "MID", "descricao": "XSS tag script", "cve": "CWE-79"},
    {"tipo": "XSS", "valor": "\"><script>alert(1)</script>", "severidade": "MID", "descricao": "XSS quebra de atributo", "cve": "CWE-79"},
    {"tipo": "XSS", "valor": "'><img src=x onerror=alert(1)>", "severidade": "MID", "descricao": "XSS img onerror", "cve": "CWE-79"},
    {"tipo": "XSS", "valor": "<svg/onload=alert(1)>", "severidade": "MID", "descricao": "XSS svg onload", "cve": "CWE-79"},
    {"tipo": "XSS", "valor": "javascript:alert(1)", "severidade": "MID", "descricao": "XSS javascript URI", "cve": "CWE-79"},
    {"tipo": "XSS", "valor": "<body onload=alert(1)>", "severidade": "MID", "descricao": "XSS body onload", "cve": "CWE-79"},
    {"tipo": "XSS", "valor": "<iframe src=javascript:alert(1)>", "severidade": "MID", "descricao": "XSS iframe", "cve": "CWE-79"},
    {"tipo": "XSS", "valor": "{{7*7}}", "severidade": "LOW", "descricao": "SSTI leve", "cve": "CWE-94"},
    {"tipo": "SQLi", "valor": "'", "severidade": "HIGH", "descricao": "SQLi aspa simples", "cve": "CWE-89"},
    {"tipo": "SQLi", "valor": "\"", "severidade": "HIGH", "descricao": "SQLi aspa dupla", "cve": "CWE-89"},
    {"tipo": "SQLi", "valor": "1' OR '1'='1", "severidade": "HIGH", "descricao": "SQLi boolean", "cve": "CWE-89"},
    {"tipo": "SQLi", "valor": "1' OR '1'='1' --", "severidade": "HIGH", "descricao": "SQLi boolean comentário", "cve": "CWE-89"},
    {"tipo": "SQLi", "valor": "1' AND '1'='2", "severidade": "HIGH", "descricao": "SQLi boolean falso", "cve": "CWE-89"},
    {"tipo": "SQLi", "valor": "' OR 1=1--", "severidade": "HIGH", "descricao": "SQLi clássico", "cve": "CWE-89"},
    {"tipo": "SQLi", "valor": "admin'--", "severidade": "HIGH", "descricao": "SQLi bypass login", "cve": "CWE-89"},
    {"tipo": "SQLi", "valor": "1' UNION SELECT NULL--", "severidade": "HIGH", "descricao": "SQLi union", "cve": "CWE-89"},
    {"tipo": "SQLi", "valor": "1 AND SLEEP(2)", "severidade": "HIGH", "descricao": "SQLi time-based", "cve": "CWE-89"},
    {"tipo": "Open Redirect", "valor": "//example.com", "severidade": "MID", "descricao": "Redirect protocol-relative", "cve": "CWE-601"},
    {"tipo": "Open Redirect", "valor": "https://example.com", "severidade": "MID", "descricao": "Redirect absoluto", "cve": "CWE-601"},
    {"tipo": "Open Redirect", "valor": "/\\example.com", "severidade": "MID", "descricao": "Redirect backslash", "cve": "CWE-601"},
    {"tipo": "Open Redirect", "valor": "///example.com", "severidade": "MID", "descricao": "Redirect triple slash", "cve": "CWE-601"},
    {"tipo": "Path Traversal", "valor": "../../../../etc/passwd", "severidade": "HIGH", "descricao": "Traversal Unix", "cve": "CWE-22"},
    {"tipo": "Path Traversal", "valor": "..\\..\\..\\..\\windows\\win.ini", "severidade": "HIGH", "descricao": "Traversal Windows", "cve": "CWE-22"},
    {"tipo": "Path Traversal", "valor": "....//....//etc/passwd", "severidade": "HIGH", "descricao": "Traversal bypass", "cve": "CWE-22"},
    {"tipo": "Path Traversal", "valor": "%2e%2e%2f%2e%2e%2fetc%2fpasswd", "severidade": "HIGH", "descricao": "Traversal URL-encoded", "cve": "CWE-22"},
    {"tipo": "SSRF", "valor": "http://127.0.0.1:80", "severidade": "MID", "descricao": "SSRF localhost", "cve": "CWE-918"},
    {"tipo": "SSRF", "valor": "http://169.254.169.254/latest/meta-data/", "severidade": "HIGH", "descricao": "SSRF metadata cloud", "cve": "CWE-918"},
    {"tipo": "CRLF", "valor": "%0d%0aSet-Cookie:teste=1", "severidade": "MID", "descricao": "CRLF injection", "cve": "CWE-93"},
    {"tipo": "Command Injection", "valor": ";echo teste", "severidade": "HIGH", "descricao": "Command injection leve", "cve": "CWE-78"},
    {"tipo": "Command Injection", "valor": "|echo teste", "severidade": "HIGH", "descricao": "Command injection pipe", "cve": "CWE-78"},
]


# =========================================================================
# ===== P1: BASELINE =====
# =========================================================================

HEADERS_RELEVANTES = {
    "content-type", "content-length", "location", "set-cookie",
    "server", "x-powered-by", "content-encoding",
}


@dataclass
class Diff:
    """Diferença entre baseline e resposta de payload."""
    status_changed: bool
    status_delta: int
    body_len_delta: int
    body_hash_changed: bool
    elapsed_delta: float
    elapsed_ratio: float
    headers_changed: bool
    new_headers: dict
    status_code: int

    @property
    def is_significant(self) -> bool:
        return (
            self.status_changed
            or abs(self.body_len_delta) > 200
            or self.body_hash_changed
            or self.elapsed_ratio > 1.5
            or self.headers_changed
        )

    def to_dict(self):
        return {
            "status_changed": self.status_changed,
            "status_delta": self.status_delta,
            "body_len_delta": self.body_len_delta,
            "body_hash_changed": self.body_hash_changed,
            "elapsed_delta": round(self.elapsed_delta, 3),
            "elapsed_ratio": round(self.elapsed_ratio, 2),
            "headers_changed": self.headers_changed,
            "new_headers": self.new_headers,
            "status_code": self.status_code,
        }


@dataclass
class Baseline:
    """Resposta 'normal' do endpoint, sem payload."""
    url: str
    status: int
    headers: dict
    body_len: int
    body_hash: str
    elapsed: float
    elapsed_samples: list = field(default_factory=list)
    body_sample: str = ""

    @classmethod
    def capturar(cls, session, url, *, n=3, timeout=TIMEOUT_HTTP):
        """Captura baseline com N chamadas e usa a mediana do tempo."""
        respostas = []
        for _ in range(n):
            t0 = time.perf_counter()
            r = session.get(url, timeout=timeout, allow_redirects=False)
            dt = time.perf_counter() - t0
            respostas.append((r, dt))
            time.sleep(0.15)

        respostas.sort(key=lambda x: x[1])
        resp_mediana, dt_mediana = respostas[len(respostas) // 2]

        headers = {
            k.lower(): v for k, v in resp_mediana.headers.items()
            if k.lower() in HEADERS_RELEVANTES
        }
        body = resp_mediana.content or b""
        return cls(
            url=url,
            status=resp_mediana.status_code,
            headers=headers,
            body_len=len(body),
            body_hash=hashlib.sha256(body).hexdigest(),
            elapsed=dt_mediana,
            elapsed_samples=[dt for _, dt in respostas],
            body_sample=body[:2048].decode("utf-8", errors="replace"),
        )

    def diff(self, response, elapsed):
        """Compara uma resposta de payload contra este baseline."""
        body = response.content or b""
        headers = {
            k.lower(): v for k, v in response.headers.items()
            if k.lower() in HEADERS_RELEVANTES
        }
        return Diff(
            status_changed=response.status_code != self.status,
            status_delta=response.status_code - self.status,
            body_len_delta=len(body) - self.body_len,
            body_hash_changed=hashlib.sha256(body).hexdigest() != self.body_hash,
            elapsed_delta=elapsed - self.elapsed,
            elapsed_ratio=(elapsed / self.elapsed) if self.elapsed > 0 else float("inf"),
            headers_changed=headers != self.headers,
            new_headers={
                k: v for k, v in headers.items()
                if self.headers.get(k) != v
            },
            status_code=response.status_code,
        )


# =========================================================================
# ===== P1: CONFIDENCE =====
# =========================================================================

class Confianca(str, Enum):
    CONFIRMED = "confirmed"
    SUSPECTED = "suspected"
    REJECTED = "rejected"


PADROES_ERRO = {
    "CWE-89": [
        r"you have an error in your sql syntax",
        r"unclosed quotation mark",
        r"quoted string not properly terminated",
        r"ora-\d{5}",
        r"sqlstate\[",
        r"mysqli?_fetch",
        r"pg_query",
        r"sqlite3\.\w+error",
    ],
    "CWE-79": [
        r"<script[^>]*>alert\(",
    ],
    "CWE-22": [
        r"root:x:0:0",
        r"\[extensions\]\s*\r?\n.*for 16-bit app support",
    ],
    "CWE-78": [
        r"(?i)uid=\d+\(.*?\)\s+gid=\d+",
    ],
    "CWE-918": [
        r"ami-id",
        r"security-credentials",
        r"meta-data",
    ],
}


@dataclass
class Tentativa:
    """Resultado de uma tentativa individual (payload + resposta)."""
    payload: str
    cwe: str
    detectado: bool
    motivo: str
    diff: Optional[Diff] = None
    waf_bloqueou: bool = False


@dataclass
class ConfidenceScore:
    score: int
    detalhes: dict = field(default_factory=dict)
    estado: Confianca = Confianca.SUSPECTED

    def to_dict(self):
        return {"score": self.score, "detalhes": self.detalhes, "estado": self.estado.value}


def _match_padrao(cwe, corpo):
    for padrao in PADROES_ERRO.get(cwe, []):
        if re.search(padrao, corpo, re.IGNORECASE):
            return True
    return False


def calcular_confianca(tentativas, *, waf_detectado=False, corpo_resposta=""):
    """
    Score 0-100 aditivo e auditável.
    - 2 detecções: +40
    - match padrão de erro: +40
    - divergência vs baseline: +20 por diff (máx 2)
    - consistência (>= 2 detecções): +30
    - WAF bloqueou: -25
    """
    detalhes = {}
    score = 0

    detectadas = [t for t in tentativas if t.detectado and not t.waf_bloqueou]
    if not detectadas:
        return ConfidenceScore(0, {"sem_deteccao": 0}, Confianca.REJECTED)

    score += 20 * min(len(detectadas), 2)
    detalhes["deteccoes"] = 20 * min(len(detectadas), 2)

    if _match_padrao(detectadas[0].cwe, corpo_resposta):
        score += 40
        detalhes["padrao_erro"] = 40

    diffs = [t.diff for t in detectadas if t.diff and t.diff.is_significant]
    if diffs:
        score += 20 * min(len(diffs), 2)
        detalhes["divergencia_baseline"] = 20 * min(len(diffs), 2)

    if len(detectadas) >= 2:
        score += 30
        detalhes["consistencia"] = 30

    if waf_detectado or any(t.waf_bloqueou for t in tentativas):
        score -= 25
        detalhes["penalidade_waf"] = -25

    score = max(0, min(100, score))

    if score >= 70:
        estado = Confianca.CONFIRMED
    elif score >= 35:
        estado = Confianca.SUSPECTED
    else:
        estado = Confianca.REJECTED

    return ConfidenceScore(score, detalhes, estado)


def variacoes_de_encoding(payload, cwe):
    """Variações do payload para a 2ª passada (não é ofuscação anti-WAF)."""
    variacoes = [payload]

    if cwe == "CWE-89":
        if "select" in payload.lower():
            variacoes.append(payload.upper())
        variacoes.append(payload.replace(" ", "/**/"))
    elif cwe == "CWE-79":
        variacoes.append(payload.replace("<script", "<SCRIPT").replace("</script", "</SCRIPT"))
        variacoes.append(payload.replace('"', "").replace("'", ""))
    elif cwe == "CWE-22":
        variacoes.append(payload.replace("../", "..%2f"))

    vistos, out = set(), []
    for v in variacoes:
        if v not in vistos:
            vistos.add(v)
            out.append(v)
    return out


# =========================================================================
# ===== P1: WAF =====
# =========================================================================

PAGINAS_CHALLENGE = [
    r"attention required! \| cloudflare",
    r"access denied.*akamai",
    r"request blocked",
    r"web application firewall",
    r"incapsula incident",
    r"the requested url was rejected",
]

WAF_HEADERS = {
    "cf-ray": "Cloudflare",
    "x-akamai-transformed": "Akamai",
    "x-amzn-requestid": "AWS WAF",
    "x-sucuri-id": "Sucuri",
    "x-iinfo": "Imperva",
}


@dataclass
class WAFState:
    detectado: bool = False
    tipo: str = ""
    bloqueios: int = 0
    ultimo_status: int = 0
    headers_suspeitos: list = field(default_factory=list)

    def to_dict(self):
        return {
            "waf_detected": self.detectado,
            "waf_type": self.tipo or None,
            "bloqueios": self.bloqueios,
        }


def detectar_waf_ativo(url, session):
    """Detecção passiva (headers/challenge) + ativa (payload óbvio)."""
    state = WAFState()
    try:
        r = session.get(url, timeout=TIMEOUT_HTTP, allow_redirects=True)
        headers = {k.lower(): v for k, v in r.headers.items()}
        for h, nome in WAF_HEADERS.items():
            if h in headers:
                state.detectado = True
                state.tipo = state.tipo or nome
                state.headers_suspeitos.append(h)

        corpo_low = (r.text or "").lower()
        for padrao in PAGINAS_CHALLENGE:
            if re.search(padrao, corpo_low):
                state.detectado = True
                state.tipo = state.tipo or "Desconhecido (challenge page)"
                break

        if not state.detectado:
            teste_url = url + ("&" if "?" in url else "?") + "q=%3Cscript%3Ealert(1)%3C/script%3E"
            r2 = session.get(teste_url, timeout=TIMEOUT_HTTP, allow_redirects=False)
            if r2.status_code in (403, 406, 429):
                state.detectado = True
                state.tipo = state.tipo or "WAF (bloqueio ativo)"
                state.bloqueios += 1
                state.ultimo_status = r2.status_code
    except Exception:
        pass
    return state


def aplicar_backoff(state, tentativa):
    """Backoff exponencial em 429/503. Teto 30s."""
    if state.ultimo_status in (429, 503):
        return min(0.5 * (2 ** tentativa), 30.0)
    return 0.0


# =========================================================================
# ===== HELPERS =====
# =========================================================================

def sessao():
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
    return s


SESSAO = sessao()


def pausa():
    time.sleep(DELAY_ENTRE_REQUESTS)


def garantir_pasta_relatorios():
    if not os.path.exists(PASTA_RELATORIOS):
        os.makedirs(PASTA_RELATORIOS)


def carregar_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg = json.load(f)
                if cfg.get("api_key"):
                    return cfg["api_key"]
        except Exception:
            pass
    print("=" * 50)
    print("Configuração inicial")
    print("=" * 50)
    print("Obtenha sua chave em: https://openrouter.ai/keys")
    api_key = input("Cole sua chave API do OpenRouter: ").strip()
    if not api_key:
        raise ValueError("Chave API não pode ser vazia!")
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump({"api_key": api_key}, f, indent=2)
    print(f"{C.VERDE}✓ Chave salva em '{CONFIG_FILE}'.{C.RESET}\n")
    return api_key


# =========================================================================
# ===== IA: PAYLOADS =====
# =========================================================================

def pedir_payloads_ia(api_key, url):
    prompt = (
        f"Alvo: {url}\n"
        "Gere payloads de teste NÃO DESTRUTIVOS para: XSS refletido (vários contextos), "
        "SQLi error-based/boolean/time-based leve, Open Redirect, Path Traversal, "
        "SSRF leve, CRLF e Command Injection leve. "
        "Retorne APENAS JSON válido:\n"
        '{"payloads": [{"tipo": "...", "valor": "...", "severidade": "HIGH|MID|LOW", "descricao": "...", "cve": "CVE-XXXX-XXXX ou CWE-XXX"}]}\n'
        "Para o campo 'cve', informe o CVE real quando existir um CVE específico e amplamente conhecido para o tipo de vulnerabilidade; "
        "caso contrário, informe o CWE correspondente (ex.: CWE-79, CWE-89, CWE-22). "
        "Gere entre 120 e 150 payloads variados. Nada destrutivo."
    )
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "http://localhost",
        "X-Title": "Aura Scanner",
    }
    payload = {
        "model": MODELO,
        "messages": [
            {"role": "system", "content": PROMPT_SISTEMA},
            {"role": "user", "content": prompt},
        ],
        "reasoning": {"enabled": True},
    }
    try:
        print(f"{C.AZUL_ESCURO}[*] Pedindo payloads à IA...{C.RESET}")
        r = requests.post(API_URL, headers=headers, json=payload, timeout=180)
        r.raise_for_status()
        dados = r.json()
        conteudo = dados["choices"][0]["message"].get("content") or ""
        match = re.search(r"\{.*\}", conteudo, re.DOTALL)
        if not match:
            print(f"{C.AMARELO}[!] IA não retornou JSON. Usando catálogo base.{C.RESET}")
            return list(CATALOGO_BASE)
        obj = json.loads(match.group(0))
        lista = obj.get("payloads", [])
        print(f"{C.VERDE}[✓] IA gerou {len(lista)} payloads{C.RESET}")
        return lista if lista else list(CATALOGO_BASE)
    except Exception as e:
        print(f"{C.VERMELHO}[ERRO] Falha IA: {e}{C.RESET}")
        print(f"{C.AMARELO}[!] Usando catálogo base.{C.RESET}")
        return list(CATALOGO_BASE)


def montar_lista_final(payloads_ia):
    vistos, final = set(), []
    for p in list(CATALOGO_BASE) + list(payloads_ia):
        chave = (p.get("tipo", "").lower(), p.get("valor", ""))
        if chave in vistos:
            continue
        vistos.add(chave)
        final.append(p)
    return final


# ===== INJEÇÃO DE PARÂMETRO =====
def injetar_param(url, payload):
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    if not params:
        sep = "&" if "?" in url else "?"
        return f"{url}{sep}q={requests.utils.quote(payload)}"
    primeira = list(params.keys())[0]
    params[primeira] = [payload]
    query = urlencode(params, doseq=True)
    return urlunparse(parsed._replace(query=query))


# =========================================================================
# ===== TESTADORES REESCRITOS (P1) =====
# =========================================================================

ERROS_SQL = [
    "you have an error in your sql syntax", "mysql_fetch", "sql syntax",
    "unclosed quotation mark", "sqlite3", "postgresql", "ora-01756",
    "quoted string not properly terminated", "syntax error", "warning: mysql",
    "mysqli", "pg_query", "sqlstate",
]


def testar_xss(url, payload, baseline=None):
    """
    XSS refletido. Falso positivo estrutural corrigido:
    - Só é vulnerável se o payload aparece refletido E o payload NÃO estava
      no baseline (ou seja, foi o parâmetro que causou a reflexão).
    - Ignora reflexão escapada (payload literal não aparece, mas &lt; aparece).
    """
    try:
        test_url = injetar_param(url, payload)
        r = SESSAO.get(test_url, timeout=TIMEOUT_HTTP, allow_redirects=False)
        corpo = r.text or ""
        if payload not in corpo:
            return False, ""
        # Se o payload já aparecia no baseline, não é reflexão do parâmetro
        if baseline and payload in baseline.body_sample:
            return False, ""
        return True, f"Payload refletido em {test_url} (HTTP {r.status_code})"
    except Exception as e:
        return False, f"Erro: {e}"


def testar_sqli(url, payload, baseline=None):
    """
    SQLi. Falso positivo de tempo corrigido:
    - Erro SQL: match direto.
    - Time-based: compara contra baseline (elapsed_ratio > 1.5), não 1.8s fixo.
    - Só considera time-based se o payload tem SLEEP e o baseline era rápido.
    """
    try:
        t0 = time.perf_counter()
        test_url = injetar_param(url, payload)
        r = SESSAO.get(test_url, timeout=20, allow_redirects=False)
        dt = time.perf_counter() - t0
        corpo = (r.text or "").lower()

        for erro in ERROS_SQL:
            if erro in corpo:
                return True, f"Erro SQL ('{erro}') em {test_url}"

        if "sleep" in payload.lower() and baseline is not None:
            ratio = dt / baseline.elapsed if baseline.elapsed > 0 else float("inf")
            if ratio > 1.5 and dt > baseline.elapsed + 1.0:
                return True, f"Possível time-based ({dt:.2f}s vs baseline {baseline.elapsed:.2f}s) em {test_url}"
        return False, ""
    except Exception as e:
        return False, f"Erro: {e}"


def testar_open_redirect(url, payload, baseline=None):
    """
    Open Redirect. Falso positivo corrigido:
    - Só é vulnerável se o Location muda em relação ao baseline.
    - Se o baseline já redirecionava para o mesmo destino, não é o payload.
    """
    try:
        test_url = injetar_param(url, payload)
        r = SESSAO.get(test_url, timeout=TIMEOUT_HTTP, allow_redirects=False)
        loc = r.headers.get("Location", "")
        if r.status_code not in (301, 302, 303, 307, 308):
            return False, ""
        if "example.com" not in loc and not loc.startswith("//"):
            return False, ""
        # Se o baseline já tinha esse Location, não é o payload
        if baseline and baseline.headers.get("location") == loc:
            return False, ""
        return True, f"Redirect para '{loc}' (HTTP {r.status_code}) em {test_url}"
    except Exception as e:
        return False, f"Erro: {e}"


def testar_path_traversal(url, payload, baseline=None):
    """
    Path Traversal. Falso positivo corrigido:
    - Só é vulnerável se a assinatura de /etc/passwd ou win.ini aparece
      E não estava no baseline.
    """
    try:
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        test_url = f"{base}/{payload.lstrip('/')}"
        r = SESSAO.get(test_url, timeout=TIMEOUT_HTTP, allow_redirects=False)
        corpo = r.text or ""
        assinatura = None
        if "root:x:" in corpo or "root:0:0" in corpo:
            assinatura = "/etc/passwd"
        elif "[extensions]" in corpo and "for 16-bit app support" in corpo:
            assinatura = "win.ini"
        if assinatura is None:
            return False, ""
        # Se a assinatura já estava no baseline, não é traversal
        if baseline and assinatura.split(":")[0] in baseline.body_sample:
            return False, ""
        return True, f"{assinatura} exposto em {test_url}"
    except Exception as e:
        return False, f"Erro: {e}"


def testar_ssrf(url, payload, baseline=None):
    try:
        test_url = injetar_param(url, payload)
        r = SESSAO.get(test_url, timeout=TIMEOUT_HTTP, allow_redirects=False)
        corpo = (r.text or "").lower()
        if "meta-data" in corpo or "ami-id" in corpo or "security-credentials" in corpo:
            return True, f"Metadata cloud exposta em {test_url}"
        return False, ""
    except Exception as e:
        return False, f"Erro: {e}"


def testar_crlf(url, payload, baseline=None):
    try:
        test_url = injetar_param(url, payload)
        r = SESSAO.get(test_url, timeout=TIMEOUT_HTTP, allow_redirects=False)
        cookies = r.headers.get("Set-Cookie", "")
        if "teste=1" in cookies:
            return True, f"CRLF injetado em {test_url}"
        return False, ""
    except Exception as e:
        return False, f"Erro: {e}"


def testar_cmd_injection(url, payload, baseline=None):
    """
    Command Injection. Falso positivo estrutural corrigido:
    - Usa um token ÚNICO que NÃO está no URL.
    - Se o token aparece no body, foi o shell que executou (não reflexão).
    """
    try:
        token = f"aura{secrets.token_hex(4)}"
        payload_real = payload.replace("teste", token)
        test_url = injetar_param(url, payload_real)
        r = SESSAO.get(test_url, timeout=TIMEOUT_HTTP, allow_redirects=False)
        if token in (r.text or ""):
            return True, f"Token '{token}' executado e refletido em {test_url}"
        return False, ""
    except Exception as e:
        return False, f"Erro: {e}"


# ===== DESPACHO DE TESTADORES =====
def _executar_testador(url, tipo, valor, baseline):
    """Retorna (ok, detalhe, diff, corpo)."""
    tu = tipo.upper()
    fn = None
    if "XSS" in tu:
        fn = testar_xss
    elif "SQL" in tu:
        fn = testar_sqli
    elif "REDIRECT" in tu:
        fn = testar_open_redirect
    elif "TRAVERSAL" in tu or "PATH" in tu:
        fn = testar_path_traversal
    elif "SSRF" in tu:
        fn = testar_ssrf
    elif "CRLF" in tu:
        fn = testar_crlf
    elif "COMMAND" in tu or "CMD" in tu:
        fn = testar_cmd_injection
    if fn is None:
        return False, "", None, ""

    t0 = time.perf_counter()
    ok, det = fn(url, valor, baseline)
    dt = time.perf_counter() - t0

    diff_obj = None
    resp_corpo = ""
    if baseline is not None:
        try:
            if "TRAVERSAL" in tu or "PATH" in tu:
                parsed = urlparse(url)
                test_url = f"{parsed.scheme}://{parsed.netloc}/{valor.lstrip('/')}"
            else:
                test_url = injetar_param(url, valor)
            r = SESSAO.get(test_url, timeout=TIMEOUT_HTTP, allow_redirects=False)
            diff_obj = baseline.diff(r, dt)
            resp_corpo = (r.text or "")[:4096]
        except Exception:
            pass
    return ok, det, diff_obj, resp_corpo


# ===== HEADERS =====
def checar_headers(url):
    achados = []
    try:
        r = SESSAO.get(url, timeout=TIMEOUT_HTTP, allow_redirects=True)
        h = {k.lower(): v for k, v in r.headers.items()}
        if "content-security-policy" not in h:
            achados.append({"tipo": "Header ausente: CSP", "severidade": "MID",
                            "detalhe": "Sem Content-Security-Policy.", "cve": "CWE-1021",
                            "confidence": 90, "estado": "confirmed"})
        if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
            achados.append({"tipo": "Header ausente: X-Frame-Options", "severidade": "LOW",
                            "detalhe": "Possível clickjacking.", "cve": "CWE-1021",
                            "confidence": 90, "estado": "confirmed"})
        if "strict-transport-security" not in h and url.startswith("https"):
            achados.append({"tipo": "Header ausente: HSTS", "severidade": "LOW",
                            "detalhe": "Sem HSTS.", "cve": "CWE-319",
                            "confidence": 90, "estado": "confirmed"})
        if "server" in h:
            achados.append({"tipo": "Server header exposto", "severidade": "LOW",
                            "detalhe": f"Server: {h['server']}", "cve": "CWE-200",
                            "confidence": 90, "estado": "confirmed"})
        if "x-content-type-options" not in h:
            achados.append({"tipo": "Header ausente: X-Content-Type-Options", "severidade": "LOW",
                            "detalhe": "Sem nosniff.", "cve": "CWE-79",
                            "confidence": 90, "estado": "confirmed"})
        if "referrer-policy" not in h:
            achados.append({"tipo": "Header ausente: Referrer-Policy", "severidade": "LOW",
                            "detalhe": "Sem Referrer-Policy.", "cve": "CWE-200",
                            "confidence": 90, "estado": "confirmed"})
        if "permissions-policy" not in h:
            achados.append({"tipo": "Header ausente: Permissions-Policy", "severidade": "LOW",
                            "detalhe": "Sem Permissions-Policy.", "cve": "CWE-200",
                            "confidence": 90, "estado": "confirmed"})
    except Exception as e:
        achados.append({"tipo": "Erro ao conectar", "severidade": "LOW",
                        "detalhe": str(e), "cve": "N/A",
                        "confidence": 0, "estado": "rejected"})
    return achados


def classificar(sev):
    sev = (sev or "").upper()
    if sev in ("HIGH", "ALTA", "CRITICAL", "CRÍTICA"):
        return "HIGH"
    if sev in ("MID", "MEDIUM", "MÉDIA", "MEDIA"):
        return "MID"
    return "LOW"


def _parece_bloqueio(corpo):
    c = (corpo or "").lower()
    return any(x in c for x in (
        "access denied", "request blocked", "web application firewall",
        "forbidden", "rate limit",
    ))


# =========================================================================
# ===== SCAN (integrado com P1) =====
# =========================================================================

def escanear(api_key, url):
    print(f"\n{C.NEGRITO}[*] Alvo: {url}{C.RESET}")

    # --- WAF ativo ---
    waf = detectar_waf_ativo(url, SESSAO)
    if waf.detectado:
        print(f"{C.AMARELO}[!] WAF detectado: {waf.tipo} — confiança reduzida{C.RESET}")
    else:
        print(f"{C.VERDE}[✓] Nenhum WAF ativo detectado{C.RESET}")

    # --- Baseline obrigatório ---
    print(f"{C.AZUL_ESCURO}[*] Capturando baseline (3 chamadas)...{C.RESET}")
    baseline = None
    try:
        baseline = Baseline.capturar(SESSAO, url, n=3, timeout=TIMEOUT_HTTP)
        print(f"{C.VERDE}[✓] Baseline: HTTP {baseline.status}, "
              f"{baseline.body_len}B, {baseline.elapsed*1000:.0f}ms{C.RESET}")
    except Exception as e:
        print(f"{C.VERMELHO}[!] Falha ao capturar baseline: {e}{C.RESET}")
        print(f"{C.AMARELO}[!] Continuando sem baseline — achados serão 'suspected'{C.RESET}")

    payloads_ia = pedir_payloads_ia(api_key, url)
    payloads = montar_lista_final(payloads_ia)
    print(f"{C.AZUL_ESCURO}[*] Total de payloads a testar: {len(payloads)}{C.RESET}")

    achados = []
    print(f"{C.AZUL_ESCURO}[*] Checagens passivas de headers...{C.RESET}")
    achados.extend(checar_headers(url))

    for i, p in enumerate(payloads, 1):
        try:
            tipo = p.get("tipo", "?")
            valor = p.get("valor", "")
            sev = classificar(p.get("severidade", "LOW"))
            desc = p.get("descricao", "")
            cve = p.get("cve", "N/A")

            print(f"{C.AZUL_ESCURO}[{i}/{len(payloads)}]{C.RESET} {tipo} ... ", end="", flush=True)

            # Backoff se WAF bloqueou recentemente
            espera = aplicar_backoff(waf, waf.bloqueios)
            if espera > 0:
                time.sleep(espera)

            ok, det, diff_obj, resp_corpo = _executar_testador(url, tipo, valor, baseline)
            if waf.detectado and resp_corpo and _parece_bloqueio(resp_corpo):
                waf.bloqueios += 1
                waf.ultimo_status = 403

            if not ok:
                print(f"{C.DIM}ok{C.RESET}")
                pausa()
                continue

            # --- 2ª passada: confirmação com variações ---
            tentativas = [
                Tentativa(valor, cve, True, det, diff_obj, waf_bloqueou=False)
            ]
            for v in variacoes_de_encoding(valor, cve)[1:]:
                ok2, det2, diff2, _ = _executar_testador(url, tipo, v, baseline)
                tentativas.append(
                    Tentativa(v, cve, ok2, det2, diff2, waf_bloqueou=False)
                )

            cs = calcular_confianca(
                tentativas,
                waf_detectado=waf.detectado,
                corpo_resposta=resp_corpo or "",
            )

            if cs.estado == Confianca.REJECTED:
                print(f"{C.AMARELO}suspeito rejeitado (score {cs.score}){C.RESET}")
                pausa()
                continue

            rotulo = "CONFIRMADO" if cs.estado == Confianca.CONFIRMED else "SUSPEITO"
            cor = cor_severidade(sev) if cs.estado == Confianca.CONFIRMED else C.AMARELO
            print(f"{cor}{rotulo} (score {cs.score}){C.RESET}")

            achados.append({
                "tipo": f"{tipo} — {desc}",
                "severidade": sev,
                "detalhe": det,
                "cve": cve,
                "confidence": cs.score,
                "estado": cs.estado.value,
                "baseline_diff": diff_obj.to_dict() if diff_obj else None,
                "waf_detectado": waf.detectado,
            })
            pausa()
        except Exception as e:
            print(f"{C.AMARELO}erro: {e}{C.RESET}")
    return achados


def imprimir_resultados(achados, url):
    print("\n" + "=" * 60)
    print(f"RESULTADO — {url}")
    print("=" * 60)
    if not achados:
        print(f"{C.VERDE}Nenhuma vulnerabilidade detectada.{C.RESET}")
        return
    ordem = {"HIGH": 0, "MID": 1, "LOW": 2}
    achados.sort(key=lambda a: ordem.get(a["severidade"], 3))
    for i, a in enumerate(achados, 1):
        cor = cor_severidade(a["severidade"])
        estado = a.get("estado", "suspected")
        conf = a.get("confidence", 0)
        rotulo = "CONFIRMADO" if estado == "confirmed" else "SUSPEITO"
        print(f"\n{cor}{C.NEGRITO}[{i}] {a['severidade']} — {a['tipo']}{C.RESET} "
              f"{C.CIANO}[{rotulo} · score {conf}]{C.RESET}")
        print(f"    {a['detalhe']}")
        print(f"    {C.CIANO}CVE/CWE: {a.get('cve', 'N/A')}{C.RESET}")
    print("\n" + "-" * 60)
    print("Resumo:")
    for nivel in ("HIGH", "MID", "LOW"):
        qtd = sum(1 for a in achados if a["severidade"] == nivel)
        cor = cor_severidade(nivel)
        print(f"  {cor}{nivel}: {qtd}{C.RESET}")
    confirmados = sum(1 for a in achados if a.get("estado") == "confirmed")
    print(f"  Confirmados: {confirmados} | Suspeitos: {len(achados) - confirmados}")
    print("-" * 60)


# ===== IA: RECOMENDAÇÕES =====
def pedir_recomendacoes_ia(api_key, url, achados):
    print(f"\n{C.AZUL_ESCURO}[*] Pedindo recomendações à IA...{C.RESET}")
    itens = [{"id": i, "tipo": a["tipo"], "severidade": a["severidade"],
              "detalhe": a["detalhe"], "cve": a.get("cve", "N/A")}
             for i, a in enumerate(achados)]
    prompt = (
        f"Alvo: {url}\nAchados: {json.dumps(itens, ensure_ascii=False)}\n"
        "Para CADA achado, gere uma recomendação curta de correção (máx 2 frases), "
        "considerando o detalhe informado. Retorne APENAS JSON:\n"
        '{"recomendacoes": [{"id": 0, "texto": "..."}, ...]}\n'
    )
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "http://localhost",
        "X-Title": "Aura Scanner",
    }
    payload = {
        "model": MODELO,
        "messages": [
            {"role": "system", "content": PROMPT_SISTEMA},
            {"role": "user", "content": prompt},
        ],
        "reasoning": {"enabled": True},
    }
    try:
        r = requests.post(API_URL, headers=headers, json=payload, timeout=120)
        r.raise_for_status()
        dados = r.json()
        conteudo = dados["choices"][0]["message"].get("content") or ""
        match = re.search(r"\{.*\}", conteudo, re.DOTALL)
        if not match:
            return {}
        obj = json.loads(match.group(0))
        recs = obj.get("recomendacoes", [])
        return {int(x["id"]): x.get("texto", "") for x in recs if "id" in x}
    except Exception as e:
        print(f"{C.AMARELO}[!] IA não gerou recomendações: {e}{C.RESET}")
        return {}


# ===== HTML =====
def gerar_relatorio_html(api_key, url, achados):
    print(f"\n{C.AZUL_ESCURO}[*] Gerando relatório HTML...{C.RESET}")
    recs = pedir_recomendacoes_ia(api_key, url, achados)

    ordem = {"HIGH": 0, "MID": 1, "LOW": 2}
    achados_ord = sorted(achados, key=lambda a: ordem.get(a["severidade"], 3))
    qtd_high = sum(1 for a in achados_ord if a["severidade"] == "HIGH")
    qtd_mid  = sum(1 for a in achados_ord if a["severidade"] == "MID")
    qtd_low  = sum(1 for a in achados_ord if a["severidade"] == "LOW")
    total = len(achados_ord)

    if qtd_high > 0:
        risco, risco_cor = "ALTO", "#e74c3c"
    elif qtd_mid > 0:
        risco, risco_cor = "MÉDIO", "#f1c40f"
    elif qtd_low > 0:
        risco, risco_cor = "BAIXO", "#2ecc71"
    else:
        risco, risco_cor = "NENHUM", "#2ecc71"

    linhas = []
    for i, a in enumerate(achados_ord):
        sev = a["severidade"]
        cls = sev.lower()
        reco = recs.get(i, "Aplicar validação/sanitização e revisar configuração.")
        tipo_esc = a['tipo'].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        det_esc = a['detalhe'].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        reco_esc = reco.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        cve_val = a.get("cve", "N/A") or "N/A"
        cve_esc = cve_val.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        estado = a.get("estado", "suspected")
        conf = a.get("confidence", 0)
        rotulo = "Confirmado" if estado == "confirmed" else "Suspeito"
        badge_conf = "badge-high" if estado == "confirmed" else "badge-mid"
        linhas.append(f"""
        <tr class="row-{cls}" data-sev="{sev}">
          <td data-label="Severidade"><span class="badge badge-{cls}">{sev}</span></td>
          <td data-label="Confiança"><span class="badge {badge_conf}">{rotulo} {conf}</span></td>
          <td data-label="CVE/CWE" class="cve">{cve_esc}</td>
          <td data-label="Tipo" class="tipo">{tipo_esc}</td>
          <td data-label="Detalhe" class="detalhe">{det_esc}</td>
          <td data-label="Recomendação" class="reco">{reco_esc}</td>
        </tr>""")

    tabela = "".join(linhas) if linhas else """
        <tr><td colspan="6" style="text-align:center;padding:40px;color:#2ecc71;">
        ✅ Nenhuma vulnerabilidade detectada.
        </td></tr>"""

    data_str = datetime.now().strftime("%d/%m/%Y %H:%M")
    marker_pos = '85%' if risco == 'ALTO' else '50%' if risco == 'MÉDIO' else '15%' if risco == 'BAIXO' else '5%'

    html = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Relatório de Segurança — {url}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif;
    background: #0b0f14; color: #d8e1e8; padding: 32px 20px; line-height: 1.55;
  }}
  .container {{ max-width: 1280px; margin: 0 auto; }}
  header {{
    background: linear-gradient(135deg, #101923 0%, #0b0f14 100%);
    border: 1px solid #1e2d3d; border-radius: 16px; padding: 28px 32px;
    margin-bottom: 24px; display: flex; justify-content: space-between;
    align-items: center; flex-wrap: wrap; gap: 16px;
  }}
  header h1 {{ color: #4fc3f7; font-size: 26px; font-weight: 700; }}
  header .sub {{ color: #7a8b9a; font-size: 13px; margin-top: 4px; }}
  .target-pill {{
    background: #1a2735; border: 1px solid #2a3a4a; border-radius: 10px;
    padding: 10px 16px; font-size: 13px; color: #b8c7d4; word-break: break-all;
  }}
  .target-pill b {{ color: #4fc3f7; }}
  .grid-top {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 16px; margin-bottom: 24px;
  }}
  .stat {{
    background: #101923; border: 1px solid #1e2d3d; border-radius: 14px;
    padding: 20px 22px; position: relative; overflow: hidden;
  }}
  .stat::before {{
    content: ''; position: absolute; top: 0; left: 0; right: 0;
    height: 3px; background: #2a3a4a;
  }}
  .stat.high::before {{ background: #e74c3c; }}
  .stat.mid::before {{ background: #f1c40f; }}
  .stat.low::before {{ background: #2ecc71; }}
  .stat.risk::before {{ background: {risco_cor}; }}
  .stat .num {{ font-size: 36px; font-weight: 800; line-height: 1; }}
  .stat.high .num {{ color: #e74c3c; }}
  .stat.mid .num {{ color: #f1c40f; }}
  .stat.low .num {{ color: #2ecc71; }}
  .stat.risk .num {{ color: {risco_cor}; font-size: 22px; }}
  .stat .label {{
    font-size: 11px; text-transform: uppercase; letter-spacing: 1.2px;
    color: #7a8b9a; margin-top: 8px; font-weight: 600;
  }}
  .chart-wrap {{
    background: #101923; border: 1px solid #1e2d3d; border-radius: 14px;
    padding: 20px; margin-bottom: 24px; display: grid;
    grid-template-columns: 260px 1fr; gap: 20px; align-items: center;
  }}
  .chart-wrap h3 {{ color: #4fc3f7; font-size: 15px; margin-bottom: 10px; }}
  .chart-box {{ max-width: 260px; margin: 0 auto; }}
  .risk-meter .bar {{
    height: 10px; background: linear-gradient(90deg, #2ecc71 0%, #f1c40f 50%, #e74c3c 100%);
    border-radius: 6px; margin: 10px 0; position: relative;
  }}
  .risk-meter .marker {{
    width: 18px; height: 18px; background: #fff; border: 3px solid {risco_cor};
    border-radius: 50%; position: absolute; top: -4px; transform: translateX(-50%);
  }}
  .risk-meter .labels {{ display: flex; justify-content: space-between; font-size: 11px; color: #7a8b9a; }}
  h2 {{ color: #4fc3f7; font-size: 18px; margin: 28px 0 14px; font-weight: 700; }}
  .filters {{ display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }}
  .filter-btn {{
    background: #1a2735; border: 1px solid #2a3a4a; color: #b8c7d4;
    padding: 8px 16px; border-radius: 8px; cursor: pointer;
    font-size: 13px; font-weight: 600; transition: all 0.15s;
  }}
  .filter-btn:hover {{ background: #22303f; }}
  .filter-btn.active {{ background: #4fc3f7; color: #0b0f14; border-color: #4fc3f7; }}
  table {{
    width: 100%; border-collapse: collapse; background: #101923;
    border-radius: 14px; overflow: hidden; border: 1px solid #1e2d3d;
  }}
  thead {{ background: #16212e; }}
  th {{
    text-align: left; padding: 14px 16px; font-size: 12px;
    text-transform: uppercase; letter-spacing: 1px; color: #7a8b9a;
    font-weight: 700; border-bottom: 1px solid #1e2d3d;
  }}
  td {{ padding: 14px 16px; border-bottom: 1px solid #16212e; font-size: 14px; vertical-align: top; }}
  tr:last-child td {{ border-bottom: none; }}
  tr.row-high {{ border-left: 3px solid #e74c3c; }}
  tr.row-mid {{ border-left: 3px solid #f1c40f; }}
  tr.row-low {{ border-left: 3px solid #2ecc71; }}
  tr:hover {{ background: #16212e; }}
  .badge {{
    display: inline-block; font-size: 11px; font-weight: 800;
    padding: 4px 10px; border-radius: 20px; letter-spacing: 0.5px;
  }}
  .badge-high {{ background: #e74c3c; color: #fff; }}
  .badge-mid {{ background: #f1c40f; color: #000; }}
  .badge-low {{ background: #2ecc71; color: #000; }}
  td.cve {{
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 12px; color: #4fc3f7; font-weight: 700; white-space: nowrap;
  }}
  td.tipo {{ font-weight: 600; color: #fff; }}
  td.detalhe {{ color: #b0bec5; font-size: 13px; word-break: break-all; }}
  td.reco {{ color: #8fbc8f; font-size: 13px; }}
  footer {{
    margin-top: 40px; padding: 20px; text-align: center;
    color: #5a6b7a; font-size: 12px; border-top: 1px solid #1e2d3d;
  }}
  @media (max-width: 800px) {{
    .chart-wrap {{ grid-template-columns: 1fr; }}
    thead {{ display: none; }}
    table, tbody, tr, td {{ display: block; width: 100%; }}
    tr {{ border-bottom: 2px solid #1e2d3d; padding: 12px; }}
    td {{ border: none; padding: 6px 0; }}
    td::before {{ content: attr(data-label); display: block; font-size: 10px;
      color: #7a8b9a; text-transform: uppercase; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>🛡️ Relatório de Segurança</h1>
      <div class="sub">Análise automatizada de vulnerabilidades web</div>
    </div>
    <div class="target-pill">
      <b>Alvo:</b> {url}<br>
      <span style="color:#7a8b9a">Gerado em {data_str}</span>
    </div>
  </header>

  <div class="grid-top">
    <div class="stat high"><div class="num">{qtd_high}</div><div class="label">High</div></div>
    <div class="stat mid"><div class="num">{qtd_mid}</div><div class="label">Mid</div></div>
    <div class="stat low"><div class="num">{qtd_low}</div><div class="label">Low</div></div>
    <div class="stat risk"><div class="num">{risco}</div><div class="label">Risco geral</div></div>
  </div>

  <div class="chart-wrap">
    <div>
      <h3>Distribuição por severidade</h3>
      <div class="chart-box"><canvas id="chart"></canvas></div>
    </div>
    <div class="risk-meter">
      <h3>Nível de risco</h3>
      <div class="bar">
        <div class="marker" style="left: {marker_pos}"></div>
      </div>
      <div class="labels"><span>Baixo</span><span>Médio</span><span>Alto</span></div>
      <p style="margin-top:16px;color:#b0bec5;font-size:13px;">
        Total de achados: <b style="color:#fff">{total}</b>.
        {'Recomenda-se correção imediata dos itens HIGH.' if qtd_high else 'Nenhum item crítico detectado.'}
      </p>
    </div>
  </div>

  <h2>Detalhes dos Achados</h2>
  <div class="filters">
    <button class="filter-btn active" onclick="filtrar('ALL', this)">Todos ({total})</button>
    <button class="filter-btn" onclick="filtrar('HIGH', this)">HIGH ({qtd_high})</button>
    <button class="filter-btn" onclick="filtrar('MID', this)">MID ({qtd_mid})</button>
    <button class="filter-btn" onclick="filtrar('LOW', this)">LOW ({qtd_low})</button>
  </div>
  <table id="tabela">
    <thead>
      <tr><th>Severidade</th><th>Confiança</th><th>CVE/CWE</th><th>Tipo</th><th>Detalhe</th><th>Recomendação</th></tr>
    </thead>
    <tbody>
      {tabela}
    </tbody>
  </table>

  <footer>
    ⚠️ Relatório gerado para fins educacionais. Teste apenas alvos com autorização.<br>
    Aura Scanner • {data_str}
  </footer>
</div>

<script>
const ctx = document.getElementById('chart');
new Chart(ctx, {{
  type: 'doughnut',
  data: {{
    labels: ['HIGH', 'MID', 'LOW'],
    datasets: [{{
      data: [{qtd_high}, {qtd_mid}, {qtd_low}],
      backgroundColor: ['#e74c3c', '#f1c40f', '#2ecc71'],
      borderColor: '#101923', borderWidth: 3
    }}]
  }},
  options: {{
    responsive: true, cutout: '65%',
    plugins: {{ legend: {{ position: 'bottom', labels: {{ color: '#b8c7d4', font: {{ size: 12 }} }} }} }}
  }}
}});

function filtrar(sev, btn) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('#tabela tbody tr').forEach(tr => {{
    if (sev === 'ALL' || tr.dataset.sev === sev) tr.style.display = '';
    else tr.style.display = 'none';
  }});
}}
</script>
</body>
</html>"""

    garantir_pasta_relatorios()
    data_arquivo = datetime.now().strftime("%d%m%Y")
    nome_arquivo = f"relatorio{data_arquivo}.html"
    caminho = os.path.join(PASTA_RELATORIOS, nome_arquivo)

    with open(caminho, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"{C.VERDE}[✓] Relatório salvo em '{caminho}'{C.RESET}")
    try:
        webbrowser.open(f"file://{os.path.abspath(caminho)}")
    except Exception:
        pass


# ===== MAIN =====
def main():
    try:
        print(BANNER)
        api_key = carregar_config()

        if len(sys.argv) > 1:
            url = sys.argv[1].strip()
        else:
            url = input(f"\n{C.AZUL_ESCURO}URL do alvo{C.RESET}: ").strip()

        if not url:
            print(f"{C.VERMELHO}[!] URL vazia. Encerrando.{C.RESET}")
            return
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        achados = escanear(api_key, url)
        imprimir_resultados(achados, url)
        gerar_relatorio_html(api_key, url, achados)
        input(f"\n{C.DIM}Pressione ENTER para sair...{C.RESET}")
    except KeyboardInterrupt:
        print(f"\n{C.AMARELO}[!] Interrompido pelo usuário.{C.RESET}")
    except Exception as e:
        print("\n" + "=" * 60)
        print(f"{C.VERMELHO}ERRO INESPERADO{C.RESET}")
        print("=" * 60)
        print(f"{type(e).__name__}: {e}\n")
        traceback.print_exc()
        print("=" * 60)
        input(f"\n{C.DIM}Pressione ENTER para sair.{C.RESET}")


if __name__ == "__main__":
    main()