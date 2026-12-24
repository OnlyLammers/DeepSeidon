# bypass/db_mssql.py — Bypass MSSQL
from bypass.base import Bypass, registrar


class BypassMSSQLVersion(Bypass):
    nome = "versioned comment /*!SELECT*/"
    tecnologia = "MSSQL"
    descricao = "Comentário versionado"

    def aplicar(self, payload, tipo_vuln):
        if "select" in payload.lower():
            return [payload.replace("SELECT", "/*!SELECT*/")]
        return []


class BypassMSSQLCase(Bypass):
    nome = "case alternado"
    tecnologia = "MSSQL"
    descricao = "Alternância de caixa"

    def aplicar(self, payload, tipo_vuln):
        return ["".join(c.upper() if i % 2 else c.lower()
                        for i, c in enumerate(payload))]


registrar("MSSQL", BypassMSSQLVersion)
registrar("MSSQL", BypassMSSQLCase)