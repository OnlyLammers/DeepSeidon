# report/html.py — Relatório HTML responsivo do DeepSeidon
import os
import hashlib
from html import escape
from datetime import datetime

from config import PASTA_RELATORIOS, garantir_pasta_relatorios, C


def gerar_relatorio(url: str, achados: list, bypasses: list = None,
                    auth_text: str = "") -> str:
    """Gera relatório HTML autossuficiente e retorna seu caminho."""
    garantir_pasta_relatorios()
    bypasses = bypasses or []
    qtd_high = sum(1 for a in achados if getattr(a, "severidade", "LOW") == "HIGH")
    qtd_mid = sum(1 for a in achados if getattr(a, "severidade", "LOW") == "MID")
    qtd_low = sum(1 for a in achados if getattr(a, "severidade", "LOW") == "LOW")
    total = len(achados)
    confirmados = sum(1 for a in achados if getattr(a, "score", 0) >= 70)
    auth_hash = hashlib.sha256(auth_text.encode()).hexdigest() if auth_text else ""

    linhas = []
    for a in achados:
        sev = str(getattr(a, "severidade", "LOW")).upper()
        sev_cls = sev.lower() if sev in ("HIGH", "MID", "LOW") else "low"
        score = int(getattr(a, "score", 0) or 0)
        estado = "Confirmado" if score >= 70 else "Suspeito"
        badge_cls = "confirmed" if score >= 70 else "suspect"
        linhas.append(f"""
        <tr data-sev="{sev_cls}">
          <td><span class="severity {sev_cls}">{escape(sev)}</span></td>
          <td><span class="confidence {badge_cls}">{estado} · {score}%</span></td>
          <td class="mono cwe">{escape(str(getattr(a, 'cwe', 'N/A') or 'N/A'))}</td>
          <td><strong>{escape(str(getattr(a, 'tipo', '')))}</strong></td>
          <td>{escape(str(getattr(a, 'tecnica', '')))}</td>
          <td class="evidence">{escape(str(getattr(a, 'evidencia', '')))}</td>
          <td class="url mono">{escape(str(getattr(a, 'url_testada', url)))}</td>
        </tr>""")

    tabela = "".join(linhas) if linhas else """
      <tr><td colspan="7"><div class="empty">
        <span class="empty-mark">✓</span><strong>Nenhum achado registrado</strong>
        <span>Não foram registrados resultados para este alvo.</span>
      </div></td></tr>"""

    bypass_linhas = []
    for b in bypasses:
        ok = bool(b.get("funcionou"))
        bypass_linhas.append(f"""
        <tr>
          <td>{escape(str(b.get('tecnologia', '')))}</td>
          <td>{escape(str(b.get('tecnica', '')))}</td>
          <td><span class="result {'ok' if ok else 'no'}">{'● Detectado' if ok else '○ Não detectado'}</span></td>
        </tr>""")
    bypass_tabela = "".join(bypass_linhas) if bypass_linhas else """
      <tr><td colspan="3" class="muted empty-small">Nenhuma variação executada.</td></tr>"""

    agora = datetime.now()
    data_str = agora.strftime("%d/%m/%Y às %H:%M")
    nome_arquivo = f"relatorio_{agora.strftime('%d%m%Y_%H%M%S_%f')}.html"
    caminho = os.path.join(PASTA_RELATORIOS, nome_arquivo)
    auth_secao = ""
    if auth_text:
        auth_secao = f"""
        <section class="panel auth-panel">
          <div class="section-heading"><div><span class="eyebrow">REFERÊNCIA</span><h2>Escopo e autorização</h2></div></div>
          <p class="muted">SHA-256 do documento informado</p><code class="hash">{auth_hash}</code>
          <details><summary>Exibir texto registrado</summary><pre>{escape(auth_text)}</pre></details>
        </section>"""

    html = f"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>DeepSeidon · Relatório</title>
<style>
:root {{ color-scheme:dark; --bg:#080d17; --panel:#101a2b; --panel2:#0d1625; --line:#1f3047; --text:#e7eef8; --muted:#91a2b9; --cyan:#56d6e8; --blue:#5995ff; --red:#ff657a; --amber:#ffc766; --green:#56d5a0; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:radial-gradient(ellipse at 15% -5%,#122844 0,transparent 38%),var(--bg); color:var(--text); font:14px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif; }}
.wrap {{ max-width:1440px; margin:auto; padding:42px 34px 60px; }}
.topline {{ display:flex; align-items:center; gap:12px; color:var(--cyan); font-size:11px; font-weight:800; letter-spacing:.17em; text-transform:uppercase; }}
.brand-mark {{ width:34px; height:34px; display:grid; place-items:center; border:1px solid #2c6275; border-radius:10px; background:#102b3b; font-size:16px; }}
.hero {{ display:flex; justify-content:space-between; align-items:flex-end; gap:24px; padding:24px 0 28px; }}
h1 {{ margin:0; font-size:clamp(28px,4vw,42px); letter-spacing:-.04em; line-height:1.13; }}
.sub {{ margin:10px 0 0; color:var(--muted); }}
.generated {{ color:var(--muted); font-size:12px; text-align:right; white-space:nowrap; }}
.target {{ margin:0 0 22px; padding:14px 17px; border:1px solid var(--line); border-radius:12px; background:#0c1523; overflow-wrap:anywhere; }}
.target-label,.eyebrow {{ color:var(--muted); font-size:10px; font-weight:800; letter-spacing:.14em; text-transform:uppercase; }}
.target-value {{ display:block; margin-top:4px; color:#c9e6f2; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }}
.metrics {{ display:grid; grid-template-columns:repeat(5,minmax(0,1fr)); gap:13px; margin-bottom:27px; }}
.metric {{ position:relative; overflow:hidden; min-height:112px; padding:17px 18px; border:1px solid var(--line); border-radius:14px; background:linear-gradient(145deg,#121e31,#0d1625); }}
.metric:after {{ content:""; position:absolute; right:-22px; top:-34px; width:90px; height:90px; border-radius:50%; background:currentColor; opacity:.055; filter:blur(4px); }}
.metric .label {{ display:block; color:var(--muted); font-size:11px; font-weight:700; letter-spacing:.08em; text-transform:uppercase; }}
.metric .number {{ display:block; margin-top:9px; font-size:31px; font-weight:750; letter-spacing:-.04em; line-height:1; }}
.metric.high {{ color:var(--red); }} .metric.mid {{ color:var(--amber); }} .metric.low {{ color:var(--green); }} .metric.total {{ color:var(--cyan); }} .metric.confirmed {{ color:var(--blue); }}
.panel {{ margin-top:20px; border:1px solid var(--line); border-radius:16px; background:linear-gradient(160deg,rgba(17,27,44,.97),rgba(11,19,32,.97)); box-shadow:0 14px 40px #0002; overflow:hidden; }}
.section-heading {{ display:flex; justify-content:space-between; align-items:center; gap:18px; padding:20px 22px 16px; }}
h2 {{ margin:4px 0 0; font-size:19px; letter-spacing:-.02em; }}
.controls {{ display:flex; align-items:center; justify-content:flex-end; flex-wrap:wrap; gap:8px; }}
.search {{ width:min(250px,50vw); padding:9px 12px; color:var(--text); background:#091321; border:1px solid var(--line); border-radius:9px; outline:none; }}
.search:focus {{ border-color:var(--cyan); box-shadow:0 0 0 3px #56d6e822; }}
.filter {{ padding:8px 11px; border:1px solid var(--line); border-radius:9px; color:var(--muted); background:#0b1422; cursor:pointer; font:inherit; font-size:12px; }}
.filter.active {{ color:var(--text); border-color:#365572; background:#17283d; }}
.table-scroll {{ overflow:visible; }}
table {{ width:100%; min-width:0; table-layout:fixed; border-collapse:collapse; text-align:left; }}
thead {{ background:#0b1422; }}
th {{ padding:11px 12px; color:#8093ac; border-top:1px solid #19283c; border-bottom:1px solid #19283c; font-size:10px; letter-spacing:.1em; text-transform:uppercase; }}
td {{ padding:13px 12px; border-bottom:1px solid #19283c; vertical-align:top; overflow-wrap:anywhere; }}
tbody tr:hover {{ background:#15223877; }}
.severity,.confidence {{ display:inline-flex; align-items:center; white-space:nowrap; border-radius:99px; padding:4px 9px; font-size:10px; font-weight:800; letter-spacing:.04em; }}
.severity.high {{ color:#ff9aa8; background:#682b3a66; border:1px solid #a5455666; }} .severity.mid {{ color:#ffd68f; background:#63491d66; border:1px solid #98712e66; }} .severity.low {{ color:#89e5bd; background:#1d554266; border:1px solid #327b5d66; }}
.confidence.confirmed {{ color:#a6c7ff; background:#23457266; }} .confidence.suspect {{ color:#c0cada; background:#34415566; }}
.mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }} .cwe {{ color:var(--cyan); white-space:nowrap; }} .evidence {{ color:#bac7d8; }} .url {{ color:#8da1ba; overflow-wrap:anywhere; word-break:break-word; }}
#findings th:nth-child(1) {{ width:9%; }} #findings th:nth-child(2) {{ width:12%; }} #findings th:nth-child(3) {{ width:8%; }} #findings th:nth-child(4) {{ width:14%; }} #findings th:nth-child(5) {{ width:12%; }} #findings th:nth-child(6) {{ width:21%; }} #findings th:nth-child(7) {{ width:24%; }}
.empty {{ min-height:172px; display:flex; flex-direction:column; align-items:center; justify-content:center; gap:6px; color:var(--muted); }} .empty strong {{ color:var(--text); font-size:15px; }} .empty-mark {{ display:grid; place-items:center; width:36px; height:36px; margin-bottom:5px; border-radius:50%; color:var(--green); background:#1d554233; font-size:18px; }} .empty-small {{ padding:20px; text-align:center; }}
.result {{ font-size:12px; font-weight:700; white-space:nowrap; }} .result.ok {{ color:var(--green); }} .result.no {{ color:var(--muted); }} .muted {{ color:var(--muted); }}
.auth-panel {{ padding:20px 22px; }} .auth-panel .section-heading {{ padding:0 0 10px; }} .hash {{ display:block; padding:11px 12px; border:1px solid var(--line); border-radius:9px; overflow-wrap:anywhere; color:#b6d5ff; background:#091321; }} details {{ margin-top:14px; color:var(--muted); }} summary {{ cursor:pointer; }} pre {{ white-space:pre-wrap; overflow-wrap:anywhere; padding:12px; border-radius:9px; background:#091321; color:var(--text); }}
.footer {{ margin-top:24px; display:flex; justify-content:space-between; gap:20px; color:#71839c; font-size:11px; }}
@media(max-width:850px) {{ .wrap {{ padding:26px 18px 42px; }} #findings th:nth-child(1) {{ width:12%; }} #findings th:nth-child(2) {{ width:14%; }} #findings th:nth-child(3) {{ width:10%; }} #findings th:nth-child(4) {{ width:18%; }} #findings th:nth-child(5) {{ width:14%; }} #findings th:nth-child(6) {{ width:22%; }} #findings th:nth-child(7) {{ width:25%; }} .metrics {{ grid-template-columns:repeat(2,minmax(0,1fr)); }} .hero {{ align-items:flex-start; flex-direction:column; }} .generated {{ text-align:left; }} .section-heading {{ align-items:flex-start; flex-direction:column; }} .controls {{ justify-content:flex-start; }} .search {{ width:100%; }} }}
@media(max-width:420px) {{ .metrics {{ grid-template-columns:1fr 1fr; gap:8px; }} .metric {{ min-height:96px; padding:14px; }} .metric .number {{ font-size:26px; }} .footer {{ flex-direction:column; }} }}
@media print {{ :root {{ color-scheme:light; }} body {{ background:#fff; color:#172033; }} .wrap {{ max-width:none; padding:0; }} .panel,.metric,.target {{ color:#172033; background:#fff; border-color:#ccd4df; box-shadow:none; }} .controls {{ display:none; }} .muted,.generated,.sub,.footer {{ color:#536176; }} th {{ color:#536176; background:#f3f6fa; }} td,th {{ border-color:#d8dee8; }} .evidence,.url {{ color:#344256; }} .severity,.confidence {{ print-color-adjust:exact; }} }}
</style>
</head>
<body>
<main class="wrap">
  <div class="topline"><span class="brand-mark">D</span> DeepSeidon <span style="color:#60738c">/</span> Relatório de segurança</div>
  <header class="hero"><div><h1>Visão geral do scan</h1><p class="sub">Resumo dos achados e resultados identificados.</p></div><div class="generated">GERADO EM<br><strong>{data_str}</strong></div></header>
  <div class="target"><span class="target-label">Alvo analisado</span><span class="target-value">{escape(str(url))}</span></div>
  <section class="metrics" aria-label="Resumo dos achados">
    <article class="metric total"><span class="label">Total de achados</span><span class="number">{total}</span></article>
    <article class="metric high"><span class="label">Alta severidade</span><span class="number">{qtd_high}</span></article>
    <article class="metric mid"><span class="label">Média severidade</span><span class="number">{qtd_mid}</span></article>
    <article class="metric low"><span class="label">Baixa severidade</span><span class="number">{qtd_low}</span></article>
    <article class="metric confirmed"><span class="label">Alta confiança</span><span class="number">{confirmados}</span></article>
  </section>
  <section class="panel">
    <div class="section-heading"><div><span class="eyebrow">DETALHAMENTO</span><h2>Achados de segurança</h2></div>
      <div class="controls"><input id="search" class="search" type="search" placeholder="Buscar achado, CWE, URL…" aria-label="Buscar nos achados">
        <button class="filter active" data-filter="all">Todos</button><button class="filter" data-filter="high">Alta</button><button class="filter" data-filter="mid">Média</button><button class="filter" data-filter="low">Baixa</button>
      </div>
    </div>
    <div class="table-scroll"><table id="findings"><thead><tr><th>Severidade</th><th>Confiança</th><th>CWE</th><th>Achado</th><th>Técnica</th><th>Evidência</th><th>URL testada</th></tr></thead><tbody>{tabela}</tbody></table></div>
  </section>
  <section class="panel"><div class="section-heading"><div><span class="eyebrow">TESTES COMPLEMENTARES</span><h2>Variações testadas</h2></div></div>
    <div class="table-scroll"><table><thead><tr><th>Tecnologia</th><th>Técnica</th><th>Resultado</th></tr></thead><tbody>{bypass_tabela}</tbody></table></div>
  </section>
  {auth_secao}
  <footer class="footer"><span>DeepSeidon · Relatório gerado localmente</span><span>{data_str}</span></footer>
</main>
<script>
(() => {{
  const input = document.getElementById('search');
  const buttons = [...document.querySelectorAll('.filter')];
  let active = 'all';
  function apply() {{
    const query = (input.value || '').toLocaleLowerCase('pt-BR');
    document.querySelectorAll('#findings tbody tr[data-sev]').forEach(row => {{
      const severityOk = active === 'all' || row.dataset.sev === active;
      row.hidden = !(severityOk && row.innerText.toLocaleLowerCase('pt-BR').includes(query));
    }});
  }}
  input.addEventListener('input', apply);
  buttons.forEach(button => button.addEventListener('click', () => {{
    active = button.dataset.filter;
    buttons.forEach(b => b.classList.toggle('active', b === button));
    apply();
  }}));
}})();
</script>
</body>
</html>"""

    with open(caminho, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"{C.VERDE}[✓] Relatório salvo em '{caminho}'{C.RESET}")
    return caminho
