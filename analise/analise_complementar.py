#!/usr/bin/env python3
"""Análises complementares do Capítulo 5: combinações de ferramentas, critério binário e IC 95% do score.

Uso (a partir da raiz do repositório):
    python3 analise/analise_complementar.py

Lê resultados/predicoes.csv, os relatórios SARIF e as respostas do LLM, e grava em resultados/:
    combinacoes.json       métricas das combinações por união (OU), interseção (E) e maioria
    criterio_binario.json  métricas contando qualquer alerta no arquivo do caso, sem olhar o CWE
    score_ic.json          score Benchmark por ferramenta e categoria, com IC 95% de Newcombe
"""
import csv, json, math, os, sys
RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "experimento"))
from pontuar import ler_sarif, ler_llm  # noqa: E402

RES = os.path.join(RAIZ, "resultados")
P = list(csv.DictReader(open(os.path.join(RES, "predicoes.csv"), encoding="utf-8")))


def metricas(vp, fp, fn, vn):
    prec = vp / (vp + fp) if vp + fp else 0.0
    rec = vp / (vp + fn); fpr = fp / (fp + vn)
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"vp": vp, "fp": fp, "fn": fn, "vn": vn, "prec": round(prec, 3), "rec": round(rec, 3),
            "fpr": round(fpr, 3), "f1": round(f1, 3), "score": round(rec - fpr, 3)}


def contar(decide):
    vp = fp = fn = vn = 0
    for r in P:
        alerta, vuln = decide(r), r["vulneravel"] == "True"
        vp += alerta and vuln; fp += alerta and not vuln; fn += (not alerta) and vuln; vn += (not alerta) and not vuln
    return metricas(vp, fp, fn, vn)


b = lambda r, k: r[k] == "True"
COMB = {
    "CodeQL OU Semgrep": lambda r: b(r, "codeql") or b(r, "semgrep"),
    "CodeQL E Semgrep": lambda r: b(r, "codeql") and b(r, "semgrep"),
    "CodeQL E LLM": lambda r: b(r, "codeql") and b(r, "llm"),
    "Semgrep E LLM": lambda r: b(r, "semgrep") and b(r, "llm"),
    "Maioria (2 de 3)": lambda r: b(r, "codeql") + b(r, "semgrep") + b(r, "llm") >= 2,
    "Todas as 3": lambda r: b(r, "codeql") and b(r, "semgrep") and b(r, "llm"),
    "Qualquer das 3": lambda r: b(r, "codeql") or b(r, "semgrep") or b(r, "llm"),
}
json.dump({k: contar(f) for k, f in COMB.items()}, open(os.path.join(RES, "combinacoes.json"), "w"), indent=1, ensure_ascii=False)

# critério binário: qualquer alerta no arquivo do caso, independentemente do CWE
alertas = {"codeql": set(ler_sarif(os.path.join(RES, "codeql.sarif"))[0]),
           "semgrep": set(ler_sarif(os.path.join(RES, "semgrep.sarif"))[0]),
           "llm": set(ler_llm(os.path.join(RES, "llm_respostas.jsonl"))[0])}
json.dump({k: contar(lambda r, k=k: r["teste"] in v) for k, v in alertas.items()},
          open(os.path.join(RES, "criterio_binario.json"), "w"), indent=1)

# IC 95% do score (recall − FPR) pelo método de Newcombe (híbrido de Wilson)
Z = 1.959964
def wilson(k, n):
    p = k / n; den = 1 + Z * Z / n
    c = (p + Z * Z / (2 * n)) / den; h = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / den
    return max(0.0, c - h), min(1.0, c + h)
ic = {}
for r in csv.DictReader(open(os.path.join(RES, "metricas_por_categoria.csv"), encoding="utf-8")):
    if not r["VP"]:
        continue
    vp, fn, fp, vn = (int(r[x]) for x in ("VP", "FN", "FP", "VN"))
    p1, p2 = vp / (vp + fn), fp / (fp + vn); (l1, u1), (l2, u2) = wilson(vp, vp + fn), wilson(fp, fp + vn)
    d = p1 - p2
    ic[f"{r['ferramenta']}|{r['categoria']}"] = [round(d, 4), round(d - math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2), 4),
                                                 round(d + math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2), 4)]
json.dump(ic, open(os.path.join(RES, "score_ic.json"), "w"), indent=1)
print("ok: combinacoes.json, criterio_binario.json, score_ic.json")
