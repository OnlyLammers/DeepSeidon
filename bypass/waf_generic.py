# bypass/waf_generic.py — Bypass genérico
from bypass.base import Bypass, registrar


class BypassGenerico(Bypass):
    nome = "encoding url + whitespace alternativo"
    tecnologia = "Generic"
    descricao = "Encoding URL e whitespace alternativo"

    def aplicar(self, payload, tipo_vuln):
        variacoes = []
        variacoes.append(payload.replace(" ", "%09"))
        variacoes.append(payload.replace(" ", "%0a"))
        variacoes.append(payload.replace(" ", "/**/"))
        return variacoes


class BypassHPP(Bypass):
    nome = "HPP (HTTP Parameter Pollution)"
    tecnologia = "Generic"
    descricao = "Poluição de parâmetros HTTP"

    def aplicar(self, payload, tipo_vuln):
        # Não muda o payload em si, mas retorna uma variação que o testador
        # pode usar para montar ?q=1&q=payload
        return [payload + "&q=" + payload]


registrar("Generic", BypassGenerico)
registrar("Generic", BypassHPP)