# bypass/waf_akamai.py — Bypass Akamai
from bypass.base import Bypass, registrar


class BypassAkamai(Bypass):
    nome = "case alternado + comment"
    tecnologia = "Akamai"
    descricao = "Alternância de caixa e comentários inline"

    def aplicar(self, payload, tipo_vuln):
        variacoes = []
        variacoes.append("".join(c.upper() if i % 2 else c.lower()
                                 for i, c in enumerate(payload)))
        if "SELECT" in payload.upper():
            variacoes.append(payload.replace("SELECT", "SEL/**/ECT"))
        return variacoes


registrar("Akamai", BypassAkamai)