# bypass/waf_imperva.py — Bypass Imperva
from bypass.base import Bypass, registrar


class BypassImperva(Bypass):
    nome = "unicode normalization"
    tecnologia = "Imperva"
    descricao = "Normalização unicode"

    def aplicar(self, payload, tipo_vuln):
        variacoes = []
        variacoes.append(payload.replace("<", "\uFF1C").replace(">", "\uFF1E"))
        variacoes.append(payload.replace(" ", "%09"))
        return variacoes


registrar("Imperva", BypassImperva)