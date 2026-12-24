# vuln/crlf.py — CRLF Injection
import time

from vuln.base import TestadorBase, Resultado, payload_seguro, montar_sessao

payloads_base = [
    {"valor": "%0d%0aSet-Cookie:aura=1", "tecnica": "crlf set-cookie"},
    {"valor": "%0d%0aLocation:https://example.com", "tecnica": "crlf location"},
    {"valor": "%0aSet-Cookie:aura=1", "tecnica": "lf only"},
    {"valor": "%0d%0a%0d%0a<html>aura</html>", "tecnica": "crlf body split"},
    {"valor": "\\r\\nSet-Cookie:aura=1", "tecnica": "literal crlf"},
]


class TestadorCRLF(TestadorBase):
    tipo = "CRLF"
    cwe = "CWE-93"
    severidade = "MID"
    payloads_base = payloads_base

    def testar(self, url, baseline, usar_ia=True):
        resultados = []
        payloads = list(self.payloads_base)
        if usar_ia:
            ia = self._pedir_payloads_ia(url, "crlf")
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

            funcionou = False
            evidencia = ""
            score = 0

            cookies = resp.headers.get("Set-Cookie", "")
            location = resp.headers.get("Location", "")

            if "aura=1" in cookies:
                funcionou = True
                evidencia = "Set-Cookie: aura=1 injetado"
                score = 90
            elif "example.com" in location:
                if baseline is None or baseline.headers.get("location") != location:
                    funcionou = True
                    evidencia = f"Location injetado: {location}"
                    score = 90
            elif "<html>aura</html>" in (resp.text or ""):
                if baseline is None or "<html>aura</html>" not in baseline.body_sample:
                    funcionou = True
                    evidencia = "Body split com HTML injetado"
                    score = 85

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
    for r in TestadorCRLF(s).testar(url, b, usar_ia=False):
        print(r)