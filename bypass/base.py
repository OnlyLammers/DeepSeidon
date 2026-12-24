# bypass/base.py — Classe base Bypass + registry + detecção de tecnologias
import re
from abc import ABC, abstractmethod


class Bypass(ABC):
    nome: str = ""
    tecnologia: str = ""
    descricao: str = ""

    @abstractmethod
    def aplicar(self, payload: str, tipo_vuln: str) -> list:
        """Retorna variações do payload que tentam furar a tecnologia."""
        ...


# ===== REGISTRY (preenchido em bypass/__init__.py) =====
BYPASSES = {}


def registrar(tecnologia: str, classe):
    """Registra uma classe de bypass para uma tecnologia."""
    BYPASSES.setdefault(tecnologia, []).append(classe)


# ===== DETECÇÃO DE TECNOLOGIAS =====
WAF_HEADERS = {
    "cf-ray": "Cloudflare",
    "x-akamai-transformed": "Akamai",
    "x-amzn-requestid": "AWS WAF",
    "x-sucuri-id": "Sucuri",
    "x-iinfo": "Imperva",
}

DB_PADROES = {
    "MySQL": [r"mysqli?_", r"mysql", r"sql syntax"],
    "PostgreSQL": [r"pg_query", r"postgresql", r"syntax error at or near"],
    "MSSQL": [r"mssql", r"sql server", r"unclosed quotation mark", r"ora-"],
    "SQLite": [r"sqlite3?\.\w+error", r"sqlite"],
}


def detectar_tecnologias(headers: dict, body: str) -> list:
    """
    Detecta WAF por header e DB por mensagem de erro.
    Retorna lista de nomes de tecnologias.
    """
    tecs = []
    h = {k.lower(): v for k, v in (headers or {}).items()}

    for header, nome in WAF_HEADERS.items():
        if header in h:
            tecs.append(nome)

    body_low = (body or "").lower()
    for db, padroes in DB_PADROES.items():
        for p in padroes:
            if re.search(p, body_low, re.IGNORECASE):
                tecs.append(db)
                break

    return tecs


def rodar_bypasses(payload: str, tipo_vuln: str, tecnologias: list,
                   testar_fn) -> list:
    """
    Executa todos os bypasses disponíveis para as tecnologias detectadas.
    testar_fn(payload_variacao) -> bool (funcionou?)
    Retorna lista de dicts: {tecnologia, tecnica, funcionou}.
    """
    from config import C

    resultados = []
    for tec in tecnologias:
        classes = BYPASSES.get(tec, [])
        for cls in classes:
            try:
                inst = cls()
            except Exception:
                continue
            variacoes = inst.aplicar(payload, tipo_vuln)
            if not variacoes:
                continue
            funcionou_alguma = False
            for v in variacoes:
                ok = testar_fn(v)
                print(f"[BYPASS][{tec}] '{inst.nome}' ... "
                      f"{C.CIANO_B}FUNCIONOU{C.RESET}" if ok else
                      f"[BYPASS][{tec}] '{inst.nome}' ... "
                      f"{C.AMARELO_D}falhou{C.RESET}")
                if ok:
                    funcionou_alguma = True
            resultados.append({
                "tecnologia": tec,
                "tecnica": inst.nome,
                "funcionou": funcionou_alguma,
            })
    return resultados