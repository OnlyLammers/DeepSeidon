# bypass/db_sqlite.py — Bypass SQLite
from bypass.base import Bypass, registrar


class BypassSQLiteHex(Bypass):
    nome = "hex literal X'...'"
    tecnologia = "SQLite"
    descricao = "Literal hexadecimal"

    def aplicar(self, payload, tipo_vuln):
        if "'" in payload:
            return [payload.replace("'", "X'27'")]
        return []


class BypassSQLiteCase(Bypass):
    nome = "case alternado"
    tecnologia = "SQLite"
    descricao = "Alternância de caixa"

    def aplicar(self, payload, tipo_vuln):
        return ["".join(c.upper() if i % 2 else c.lower()
                        for i, c in enumerate(payload))]


registrar("SQLite", BypassSQLiteHex)
registrar("SQLite", BypassSQLiteCase)