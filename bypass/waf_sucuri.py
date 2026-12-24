# bypass/waf_sucuri.py — Bypass Sucuri
from bypass.base import Bypass, registrar


class BypassSucuri(Bypass):
    nome = "case alternado + comment"
    tecnologia = "Sucuri"
    descricao = "Alternância de caixa e comment split"

    def aplicar(self, payload, tipo_vuln):
        variacoes = []
        variacoes.append("".join(c.upper() if i % 2 else c.lower()
                                 for i, c in enumerate(payload)))
        if "script" in payload.lower():
            variacoes.append(payload.replace("script", "scr<!-- -->ipt"))
        return variacoes


registrar("Sucuri", BypassSucuri)