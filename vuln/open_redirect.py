# vuln/open_redirect.py — Open Redirect
import time

from vuln.base import TestadorBase, Resultado, payload_seguro, montar_sessao

payloads_base = [
    {"valor": "//example.com", "tecnica": "protocol-relative"},
    {"valor": "https://example.com", "tecnica": "absoluto"},
    {"valor": "/\\example.com", "tecnica": "backslash"},
    {"valor": "///example.com", "tecnica": "triple slash"},
    {"valor": "//example.com/%2f..", "tecnica": "bypass decode"},
    {"valor": "https://example.com@alvo.com", "tecnica": "userinfo bypass"},
    {"valor": "//example.com\\@alvo.com", "tecnica": "mixed slash"},
    {"valor": "javascript:alert(1)", "tecnica": "javascript URI"},
]


class TestadorOpenRedirect(TestadorBase):
    tipo = "Open Redirect"
    cwe = "CWE-601"
    severidade = "MID"
    payloads_base = payloads_base

    def testar(self, url, baseline, usar_ia=True):
        resultados = []
        payloads = list(self.payloads_base)
        if usar_ia:
            ia = self._pedir_payloads_ia(url, "redirect")
            vistos = {p["valor"] for p in payloads}
            for p in ia:
                v = p.get("valor", "")
                if v and v not in vistos:
                    payloads.append({"valor": v, "tecnica": p.get("tecnica", "ia")})
                    vistos.add(v)

        total = len(payloads)
        for i, p in enumerate(payloads, 1):
            valor = p["valor"]
            tecnica = p.get("tecnica", "")
            if not payload_seguro(valor):
                self._imprimir(i, total, tecnica, False)
                continue

            test_url = self._injetar(url, valor)
            try:
                resp, dt = self._fazer_requisicao(test_url)
            except Exception:
                self._imprimir(i, total, tecnica, False)
                continue

            loc = resp.headers.get("Location", "")
            funcionou = False
            evidencia = ""
            score = 0

            if resp.status_code in (301, 302, 303, 307, 308):
                if "example.com" in loc or loc.startswith("//"):
                    # só é vuln se o baseline não redirecionava para o mesmo lugar
                    if baseline is None or baseline.headers.get("location") != loc:
                        funcionou = True
                        evidencia = f"Redirect para '{loc}' (HTTP {resp.status_code})"
                        score = 90

            self._imprimir(i, total, tecnica, funcionou, score if funcionou else None)

            if funcionou:
                resultados.append(Resultado(
                    tipo=self.tipo, payload=valor, tecnica=tecnica,
                    funcionou=True, score=score, evidencia=evidencia,
                    url_testada=test_url, status_http=resp.status_code,
                    tempo_ms=int(dt * 1000), cwe=self.cwe, severidade=self.severidade,
                ))
            time.sleep(0.25)
        return resultados


if __name__ == "__main__":
    import sys
    from vuln.base import Baseline, montar_sessao
    url = sys.argv[1] if len(sys.argv) > 1 else input("URL: ")
    s = montar_sessao()
    b = Baseline.capturar(s, url)
    for r in TestadorOpenRedirect(s).testar(url, b, usar_ia=False):
        print(r)