# main.py — Orquestrador simples do DeepSeidon
import argparse
import os
import sys

from config import C, carregar_config, cor_severidade, TIMEOUT_HTTP
from vuln.base import Baseline, montar_sessao
from vuln.sqli import TestadorSQLi
from vuln.xss import TestadorXSS
from vuln.cmd_injection import TestadorCmdInjection
from vuln.ssti import TestadorSSTI
from vuln.path_traversal import TestadorPathTraversal
from vuln.ssrf import TestadorSSRF
from vuln.open_redirect import TestadorOpenRedirect
from vuln.crlf import TestadorCRLF
from vuln.headers import TestadorHeaders
from bypass.base import detectar_tecnologias, rodar_bypasses
import bypass  # registra todos os bypasses
from report.html import gerar_relatorio

# ===== BANNER =====
_ART = r"""
████████▄     ▄████████    ▄████████    ▄███████▄    ▄████████    ▄████████  ▄█  ████████▄   ▄██████▄  ███▄▄▄▄   
███   ▀███   ███    ███   ███    ███   ███    ███   ███    ███   ███    ███ ███  ███   ▀███ ███    ███ ███▀▀▀██▄ 
███    ███   ███    █▀    ███    █▀    ███    ███   ███    █▀    ███    █▀  ███▌ ███    ███ ███    ███ ███   ███ 
███    ███  ▄███▄▄▄      ▄███▄▄▄       ███    ███   ███         ▄███▄▄▄     ███▌ ███    ███ ███    ███ ███   ███ 
███    ███ ▀▀███▀▀▀     ▀▀███▀▀▀     ▀█████████▀  ▀███████████ ▀▀███▀▀▀     ███▌ ███    ███ ███    ███ ███   ███ 
███    ███   ███    █▄    ███    █▄    ███                 ███   ███    █▄  ███  ███    ███ ███    ███ ███   ███ 
███   ▄███   ███    ███   ███    ███   ███           ▄█    ███   ███    ███ ███  ███   ▄███ ███    ███ ███   ███ 
████████▀    ██████████   ██████████  ▄████▀       ▄████████▀    ██████████ █▀   ████████▀   ▀██████▀   ▀█   █▀  
""".strip("\n").splitlines()

_PALETA_FRIA = [
    C.GELO, C.CIANO_CLARO, C.TURQUESA, C.AZUL_CLARO,
    C.AZUL_MEDIO, C.AZUL, C.INDIGO, C.VIOLETA,
]


def banner():
    for i, linha in enumerate(_ART):
        print(f"{_PALETA_FRIA[i % len(_PALETA_FRIA)]}{linha}{C.RESET}")
    print(f"{C.NEGRITO}{C.GELO}DeepSeidon — Scanner de Vulnerabilidades Web{C.RESET}\n")

# Mapeamento de módulos
MODULOS = {
    "sqli": TestadorSQLi,
    "xss": TestadorXSS,
    "cmd": TestadorCmdInjection,
    "ssti": TestadorSSTI,
    "traversal": TestadorPathTraversal,
    "ssrf": TestadorSSRF,
    "redirect": TestadorOpenRedirect,
    "crlf": TestadorCRLF,
    "headers": TestadorHeaders,
}


def detectar_waf_passivo(session, url):
    """Detecção passiva de WAF por headers/challenge."""
    try:
        r = session.get(url, timeout=TIMEOUT_HTTP, allow_redirects=True)
        headers = {k.lower(): v for k, v in r.headers.items()}
        tecs = detectar_tecnologias(headers, r.text or "")
        wafs = [t for t in tecs if t not in ("MySQL", "PostgreSQL", "MSSQL", "SQLite")]
        if wafs:
            print(f"{C.AMARELO}[WAF] {', '.join(wafs)} detectado.{C.RESET}")
            return wafs
    except Exception:
        pass
    print(f"{C.VERDE}[WAF] Nenhum WAF detectado passivamente.{C.RESET}")
    return []


def executar_scan(url, modulos, usar_bypass, usar_ia):
    session = montar_sessao()
    wafs = detectar_waf_passivo(session, url)

    print(f"{C.AZUL}[*] Capturando baseline (3 GETs)...{C.RESET}")
    try:
        baseline = Baseline.capturar(session, url, n=3)
        print(f"{C.VERDE}[✓] Baseline: HTTP {baseline.status}, "
              f"{baseline.body_len}B, {baseline.elapsed*1000:.0f}ms{C.RESET}")
    except Exception as e:
        print(f"{C.VERMELHO}[!] Falha no baseline: {e}{C.RESET}")
        baseline = None

    achados = []
    bypass_resultados = []

    for nome_mod in modulos:
        cls = MODULOS.get(nome_mod)
        if not cls:
            print(f"{C.AMARELO}[!] Módulo desconhecido: {nome_mod}{C.RESET}")
            continue

        print(f"\n{C.NEGRITO}{'='*60}{C.RESET}")
        print(f"{C.NEGRITO}[*] Testando {cls.tipo}...{C.RESET}")
        print(f"{C.NEGRITO}{'='*60}{C.RESET}")

        testador = cls(session)
        try:
            resultados = testador.testar(url, baseline, usar_ia=usar_ia)
        except Exception as e:
            print(f"{C.VERMELHO}[!] Erro em {cls.tipo}: {e}{C.RESET}")
            continue

        achados.extend(resultados)
        if usar_bypass and resultados:
            for res in resultados:
                tecs = detectar_tecnologias({}, res.evidencia or "")
                if wafs:
                    tecs = list(set(tecs + wafs))
                if not tecs:
                    tecs = ["Generic"]

                def testar_bypass(payload_var):
                    try:
                        test_url = testador._injetar(url, payload_var)
                        resp, _ = testador._fazer_requisicao(test_url)
                        corpo = resp.text or ""
                        if payload_var in corpo:
                            return True
                        if res.cwe == "CWE-89":
                            from vuln.base import match_padrao
                            return match_padrao("CWE-89", corpo)
                        return False
                    except Exception:
                        return False

                bypass_resultados.extend(
                    rodar_bypasses(res.payload, res.tipo, tecs, testar_bypass)
                )

    return achados, bypass_resultados


def imprimir_resumo(achados):
    print(f"\n{C.NEGRITO}{'='*60}{C.RESET}")
    print(f"{C.NEGRITO}RESUMO FINAL{C.RESET}")
    print(f"{C.NEGRITO}{'='*60}{C.RESET}")

    qtd_high = sum(1 for a in achados if a.severidade == "HIGH")
    qtd_mid = sum(1 for a in achados if a.severidade == "MID")
    qtd_low = sum(1 for a in achados if a.severidade == "LOW")
    confirmados = sum(1 for a in achados if a.score >= 70)
    suspeitos = sum(1 for a in achados if 35 <= a.score < 70)

    print(f"[RESUMO] {C.VERMELHO}HIGH: {qtd_high}{C.RESET} | "
          f"{C.AMARELO}MID: {qtd_mid}{C.RESET} | "
          f"{C.VERDE}LOW: {qtd_low}{C.RESET} | "
          f"Confirmados: {confirmados} | Suspeitos: {suspeitos}")

    if achados:
        print(f"\n{C.NEGRITO}Detalhes:{C.RESET}")
        for i, a in enumerate(achados, 1):
            cor = cor_severidade(a.severidade)
            rotulo = "CONFIRMADO" if a.score >= 70 else "SUSPEITO"
            print(f"  {cor}[{i}] {a.severidade} — {a.tipo} ({a.tecnica}) "
                  f"[{rotulo} score {a.score}]{C.RESET}")
            print(f"      Evidência: {a.evidencia}")
            print(f"      URL: {a.url_testada}")


def main():
    parser = argparse.ArgumentParser(
        description="DeepSeidon — Scanner de vulnerabilidades web"
    )
    parser.add_argument("url", help="URL do alvo")
    parser.add_argument(
        "--only", default="",
        help="Módulos separados por vírgula (sqli,xss,cmd,ssti,traversal,ssrf,redirect,crlf,headers)"
    )
    parser.add_argument("--bypass", action="store_true",
                        help="Executar bypasses nas tecnologias detectadas")
    parser.add_argument("--no-ai", action="store_true",
                        help="Não usar IA (apenas catálogo base)")
    parser.add_argument("--auth-file", default="",
                        help="Arquivo opcional para registrar escopo/autorização no relatório")
    args = parser.parse_args()

    banner()
    url = args.url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    if not args.no_ai:
        try:
            carregar_config()
        except Exception as e:
            print(f"{C.AMARELO}[!] IA desabilitada: {e}{C.RESET}")
            args.no_ai = True

    modulos = ([m.strip().lower() for m in args.only.split(",")]
               if args.only else list(MODULOS.keys()))

    auth_text = ""
    if args.auth_file and os.path.exists(args.auth_file):
        with open(args.auth_file, "r", encoding="utf-8") as f:
            auth_text = f.read()

    achados, bypass_resultados = executar_scan(
        url, modulos, args.bypass, usar_ia=not args.no_ai
    )
    imprimir_resumo(achados)
    gerar_relatorio(url, achados, bypass_resultados, auth_text)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{C.AMARELO}[!] Interrompido pelo usuário.{C.RESET}")
        sys.exit(0)
