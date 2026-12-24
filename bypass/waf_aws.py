# bypass/waf_aws.py — Bypass AWS WAF
from bypass.base import Bypass, registrar


class BypassAWS(Bypass):
    nome = "encoding duplo"
    tecnologia = "AWS WAF"
    descricao = "Codificação dupla de caracteres"

    def aplicar(self, payload, tipo_vuln):
        variacoes = []
        variacoes.append(payload.replace("<", "%253C").replace(">", "%253E"))
        variacoes.append(payload.replace("'", "%2527"))
        return variacoes


registrar("AWS WAF", BypassAWS)