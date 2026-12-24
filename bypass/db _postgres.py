# bypass/db_postgres.py — Bypass PostgreSQL
from bypass.base import Bypass, registrar


class BypassPostgresDollar(Bypass):
    nome = "dollar quoting $$text$$"
    tecnologia = "PostgreSQL"
    descricao = "Dollar quoting"

    def aplicar(self, payload, tipo_vuln):
        return [payload.replace("'", "$$")]


class BypassPostgresEscape(Bypass):
    nome = "escape string E'\\x27'"
    tecnologia = "PostgreSQL"
    descricao = "Escape string do PostgreSQL"

    def aplicar(self, payload, tipo_vuln):
        return [payload.replace("'", "E'\\x27'")]


registrar("PostgreSQL", BypassPostgresDollar)
registrar("PostgreSQL", BypassPostgresEscape)