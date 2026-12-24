# vuln/headers.py — Headers de segurança ausentes
import time

from vuln.base import TestadorBase, Resultado, montar_sessao
from config import TIMEOUT_HTTP, C

CHECAGENS = [
    ("content-security-policy", "CSP ausente", "CWE-1021", "MID",
     "Sem Content-Security-Policy."),
    ("x-frame-options", "X-Frame-Options ausente", "CWE-1021", "LOW",
     "Possível clickjacking."),
    ("strict-transport-security", "HSTS ausente", "CWE-319", "LOW",
     "Sem HSTS em conexão HTTPS."),
    ("x-content-type-options", "X-Content-Type-Options ausente", "CWE-79", "LOW",
     "Sem nosniff."),
    ("referrer-policy", "Referrer-Policy ausente", "CWE-200", "LOW",
     "Sem Referrer-Policy."),
    ("permissions-policy", "Permissions-Policy ausente", "CWE-200", "LOW",
     "Sem Permissions-Policy."),
]


class TestadorHeaders(TestadorBase):
    tipo = "Headers"
    cwe = "CWE-200"
    severidade = "LOW"
    payloads_base = []

    def testar(self, url, baseline, usar_ia=True):
        resultados = []
        try:
            resp = self.session.get(url, timeout=TIMEOUT_HTTP, allow_redirects=True)
            headers = {k.lower(): v for k, v in resp.headers.items()}
        except Exception as e:
            print(f"[Headers] erro ao conectar: {e}")
            return resultados

        total = len(CHECAGENS) + 1  # +1 para server header
        idx = 0

        for header_name, titulo, cwe, sev, desc in CHECAGENS:
            idx += 1
            # HSTS só faz sentido em HTTPS
            if header_name == "strict-transport-security" and not url.startswith("https"):
                self._imprimir(idx, total, titulo, False)
                continue

            if header_name not in headers:
                print(f"[Headers] checagem {idx}/{total} ({titulo}) ... "
                      f"{C.VERDE}FUNCIONOU (score 90){C.RESET}")
                resultados.append(Resultado(
                    tipo=f"Header ausente: {titulo}",
                    payload="",
                    tecnica="checagem passiva",
                    funcionou=True,
                    score=90,
                    evidencia=desc,
                    url_testada=url,
                    status_http=resp.status_code,
                    tempo_ms=0,
                    cwe=cwe,
                ))
            else:
                print(f"[Headers] checagem {idx}/{total} ({titulo}) ... "
                      f"{C.CINZA_ESC}falhou{C.RESET}")

        # Server header exposto
        idx += 1
        if "server" in headers:
            print(f"[Headers] checagem {idx}/{total} (Server exposto) ... "
                  f"{C.VERDE}FUNCIONOU (score 90){C.RESET}")
            resultados.append(Resultado(
                tipo="Server header exposto",
                payload="",
                tecnica="checagem passiva",
                funcionou=True,
                score=90,
                evidencia=f"Server: {headers['server']}",
                url_testada=url,
                status_http=resp.status_code,
                tempo_ms=0,
                cwe="CWE-200",
                severidade="LOW",
            ))
        else:
            print(f"[Headers] checagem {idx}/{total} (Server exposto) ... "
                  f"{C.CINZA_ESC}falhou{C.RESET}")

        return resultados


if __name__ == "__main__":
    import sys
    from vuln.base import Baseline, montar_sessao
    url = sys.argv[1] if len(sys.argv) > 1 else input("URL: ")
    s = montar_sessao()
    b = Baseline.capturar(s, url)
    for r in TestadorHeaders(s).testar(url, b, usar_ia=False):
        print(r)