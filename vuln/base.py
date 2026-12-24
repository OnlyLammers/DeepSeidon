# vuln/base.py — Classe base TestadorBase + Resultado + score
import re
import time
import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse

import requests
from config import TIMEOUT_HTTP, USER_AGENT, C

# ===== DENYLIST (payloads destrutivos) =====
DENYLIST = [
    "drop ", "delete ", "update ", "truncate ", "shutdown",
    "rm -rf", "del /", "format c:", "mkfs",
]


def payload_seguro(payload: str) -> bool:
    """Retorna True se o payload não contém termos destrutivos."""
    low = payload.lower()
    return not any(t in low for t in DENYLIST)


# ===== RESULTADO =====
@dataclass
class Resultado:
    tipo: str
    payload: str
    tecnica: str
    funcionou: bool
    score: int
    evidencia: str
    url_testada: str
    status_http: int
    tempo_ms: int
    cwe: str
    severidade: str = "MID"

    def to_dict(self):
        return {
            "tipo": self.tipo,
            "payload": self.payload,
            "tecnica": self.tecnica,
            "funcionou": self.funcionou,
            "score": self.score,
            "evidencia": self.evidencia,
            "url_testada": self.url_testada,
            "status_http": self.status_http,
            "tempo_ms": self.tempo_ms,
            "cwe": self.cwe,
            "severidade": self.severidade,
        }


# ===== BASELINE =====
@dataclass
class Baseline:
    url: str
    status: int
    body_len: int
    body_hash: str
    elapsed: float
    body_sample: str
    headers: dict = field(default_factory=dict)

    @classmethod
    def capturar(cls, session, url, n=3):
        respostas = []
        for _ in range(n):
            t0 = time.perf_counter()
            try:
                r = session.get(url, timeout=TIMEOUT_HTTP, allow_redirects=False)
                dt = time.perf_counter() - t0
                respostas.append((r, dt))
            except Exception:
                pass
            time.sleep(0.15)

        if not respostas:
            raise RuntimeError("Não foi possível capturar baseline")

        respostas.sort(key=lambda x: x[1])
        r, dt = respostas[len(respostas) // 2]
        body = r.content or b""
        return cls(
            url=url,
            status=r.status_code,
            body_len=len(body),
            body_hash=hashlib.sha256(body).hexdigest(),
            elapsed=dt,
            body_sample=body[:4096].decode("utf-8", errors="replace"),
            headers={k.lower(): v for k, v in r.headers.items()},
        )


# ===== PADRÕES DE ERRO POR CWE =====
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
        r"syntax error at or near",
    ],
    "CWE-79": [
        r"<script[^>]*>alert\(",
    ],
    "CWE-22": [
        r"root:x:0:0",
        r"\[extensions\]\s*\r?\n.*for 16-bit app support",
    ],
    "CWE-78": [
        r"uid=\d+\(.*?\)\s+gid=\d+",
    ],
    "CWE-918": [
        r"ami-id",
        r"security-credentials",
        r"meta-data",
    ],
    "CWE-94": [
        r"\b49\b",
    ],
}


def match_padrao(cwe: str, corpo: str) -> bool:
    """Verifica se o corpo da resposta contém assinatura de erro do CWE."""
    for padrao in PADROES_ERRO.get(cwe, []):
        if re.search(padrao, corpo, re.IGNORECASE):
            return True
    return False


# ===== CLASSE BASE =====
class TestadorBase(ABC):
    tipo: str = ""
    cwe: str = ""
    severidade: str = "MID"
    payloads_base: list = []

    def __init__(self, session):
        self.session = session

    @abstractmethod
    def testar(self, url: str, baseline: Optional[Baseline], usar_ia: bool = True) -> list:
        """Executa os testes e retorna lista de Resultado."""
        ...

    def _injetar(self, url: str, payload: str) -> str:
        """Injeta o payload no primeiro parâmetro da query string."""
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        if not params:
            sep = "&" if "?" in url else "?"
            return f"{url}{sep}q={requests.utils.quote(payload, safe='')}"
        primeira = list(params.keys())[0]
        params[primeira] = [payload]
        query = urlencode(params, doseq=True)
        return urlunparse(parsed._replace(query=query))

    def _comparar_baseline(self, resp, baseline: Optional[Baseline], elapsed: float) -> int:
        """Score 0-100 comparando resposta vs baseline."""
        if baseline is None:
            return 0
        score = 0
        body = resp.content or b""
        if resp.status_code != baseline.status:
            score += 30
        if abs(len(body) - baseline.body_len) > 200:
            score += 25
        if hashlib.sha256(body).hexdigest() != baseline.body_hash:
            score += 15
        if baseline.elapsed > 0 and elapsed / baseline.elapsed > 1.5:
            score += 20
        return min(score, 100)

    def _pedir_payloads_ia(self, url: str, categoria: str) -> list:
        """Usa ai/client.py para gerar payloads extras."""
        try:
            from ai.client import pedir_json
            from prompt.prompt import SYSTEM_PROMPT, PROMPTS_POR_CATEGORIA
            prompt = PROMPTS_POR_CATEGORIA.get(categoria)
            if not prompt:
                return []
            resp = pedir_json(SYSTEM_PROMPT, f"Alvo: {url}\n{prompt}")
            return resp.get("payloads", [])
        except Exception:
            return []

    def _fazer_requisicao(self, test_url: str):
        """Faz GET e retorna (resp, elapsed)."""
        t0 = time.perf_counter()
        resp = self.session.get(test_url, timeout=TIMEOUT_HTTP, allow_redirects=False)
        dt = time.perf_counter() - t0
        return resp, dt

    def _score_final(self, resp, baseline, elapsed, cwe, corpo) -> int:
        """Combina padrão de erro + divergência baseline."""
        score = self._comparar_baseline(resp, baseline, elapsed)
        if match_padrao(cwe, corpo):
            score += 40
        return min(score, 100)

    def _imprimir(self, idx, total, tecnica, resultado, score=None):
        """Imprime linha de progresso no terminal."""
        from config import C
        if resultado:
            score_txt = f" (score {score})" if score is not None else ""
            print(f"[{self.tipo}] payload {idx}/{total} ({tecnica}) ... "
                  f"{C.VERDE}FUNCIONOU{score_txt}{C.RESET}")
        else:
            print(f"[{self.tipo}] payload {idx}/{total} ({tecnica}) ... "
                  f"{C.CINZA_ESC}falhou{C.RESET}")


def montar_sessao() -> requests.Session:
    """Cria sessão requests com User-Agent configurado."""
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
    return s