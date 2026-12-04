#!/usr/bin/env python3
"""Pontua os resultados contra o gabarito do OWASP Benchmark.

Uso:
    python3 pontuar.py resultados/semgrep.sarif resultados/codeql.sarif resultados/llm_respostas.jsonl

Gera em resultados/:
    metricas_por_categoria.csv   VP, FP, FN, VN, precisão, recall, FPR, F1 e score por ferramenta e categoria
    predicoes.csv                o veredito de cada ferramenta em cada caso (base dos testes estatísticos)
    mcnemar.csv                  comparação par a par entre ferramentas (teste exato de McNemar)
Um caso conta como "detectado" quando a ferramenta aponta, no arquivo do caso,
um CWE equivalente ao da categoria (tabela EQUIVALENCIAS em benchmark_comum.py).
"""
import csv
import json
import math
import os
import sys
from collections import defaultdict

from benchmark_comum import (RE_TESTE, acerta_categoria, carregar_gabarito,
                             cwe_do_campo, cwes_do_texto)


def nome_ferramenta(caminho):
    return os.path.splitext(os.path.basename(caminho))[0].replace("_respostas", "")


def ler_sarif(caminho):
    """Retorna ({teste: set(CWEs)}, alertas fora dos casos de teste)."""
    with open(caminho, encoding="utf-8") as f:
        sarif = json.load(f)
    achados, fora = defaultdict(set), 0
    for run in sarif.get("runs", []):
        regras = {}
        componentes = [run["tool"]["driver"]] + run["tool"].get("extensions", [])
        for comp in componentes:
            for r in comp.get("rules", []):
                texto = json.dumps(r.get("properties", {})) + " " + r.get("id", "")
                regras[r["id"]] = cwes_do_texto(texto)
        for res in run.get("results", []):
            cwes = set(regras.get(res.get("ruleId", ""), set()))
            cwes |= cwes_do_texto(json.dumps(res.get("properties", {})))
            testes = set()
            for loc in res.get("locations", []):
                uri = loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
                testes |= set(RE_TESTE.findall(uri))
            if not testes:
                fora += 1
            for t in testes:
                achados[t] |= cwes
    return achados, fora


def ler_llm(caminho):
    """Retorna ({teste: set(CWEs)}, casos cobertos, respostas inválidas)."""
    achados, cobertos, invalidas = defaultdict(set), set(), 0
    with open(caminho, encoding="utf-8") as f:
        for linha in f:
            if not linha.strip():
                continue
            r = json.loads(linha)
            cobertos.add(r["teste"])
            if not r.get("valido"):
                invalidas += 1
            for v in r.get("vulnerabilidades", []):
                achados[r["teste"]] |= cwe_do_campo(v.get("cwe"))
    return achados, cobertos, invalidas


def wilson(x, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = x / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (c - m, c + m)


def metricas(vp, fp, fn, vn):
    prec = vp / (vp + fp) if vp + fp else float("nan")
    rec = vp / (vp + fn) if vp + fn else float("nan")
    fpr = fp / (fp + vn) if fp + vn else float("nan")
    f1 = 2 * prec * rec / (prec + rec) if prec + rec and not math.isnan(prec + rec) else float("nan")
    return prec, rec, fpr, f1, rec - fpr


def mcnemar_exato(b, c):
    n = b + c
    if n == 0:
        return 1.0
    cauda = sum(math.comb(n, k) for k in range(0, min(b, c) + 1))
    return min(1.0, 2 * cauda / 2 ** n)


def main(arquivos):
    gab = carregar_gabarito()
    predicoes, cobertura, notas = {}, {}, []
    for arq in arquivos:
        nome = nome_ferramenta(arq)
        if arq.endswith(".jsonl"):
            achados, cobertos, inval = ler_llm(arq)
            notas.append(f"{nome}: {len(cobertos)} casos, {inval} respostas inválidas ou com erro (contadas como 'não vulnerável')")
        else:
            achados, fora = ler_sarif(arq)
            cobertos = set(gab)
            notas.append(f"{nome}: {fora} alertas fora dos arquivos de caso de teste (ignorados)")
        cobertura[nome] = cobertos & set(gab)
        predicoes[nome] = {t: acerta_categoria(achados.get(t, set()), gab[t]["categoria"]) for t in cobertura[nome]}

    comuns = set.intersection(*cobertura.values())
    conjuntos = {"base completa": None}
    if len(comuns) < len(gab):
        conjuntos = {"casos em comum": comuns}

    os.makedirs("resultados", exist_ok=True)
    linhas = []
    for rotulo, filtro in conjuntos.items():
        for nome, pred in predicoes.items():
            testes = sorted(filtro if filtro is not None else cobertura[nome])
            por_cat = defaultdict(lambda: [0, 0, 0, 0])
            for t in testes:
                g, p = gab[t], pred[t]
                i = 0 if g["real"] and p else 1 if p else 2 if g["real"] else 3
                por_cat[g["categoria"]][i] += 1
            total = [sum(v[i] for v in por_cat.values()) for i in range(4)]
            for cat in sorted(por_cat) + ["TOTAL"]:
                vp, fp, fn, vn = total if cat == "TOTAL" else por_cat[cat]
                prec, rec, fpr, f1, score = metricas(vp, fp, fn, vn)
                ic_p, ic_r = wilson(vp, vp + fp), wilson(vp, vp + fn)
                linhas.append([rotulo, nome, cat, len(testes) if cat == "TOTAL" else vp + fp + fn + vn,
                               vp, fp, fn, vn, prec, ic_p[0], ic_p[1], rec, ic_r[0], ic_r[1], fpr, f1, score])
            # média das categorias, como no scorecard oficial do Benchmark
            cats = [metricas(*por_cat[c]) for c in por_cat]

            def media(i):
                v = [c[i] for c in cats if not math.isnan(c[i])]
                return sum(v) / len(v) if v else float("nan")
            linhas.append([rotulo, nome, "MEDIA_CATEGORIAS", len(testes), "", "", "", "", "", "", "",
                           media(1), "", "", media(2), "", media(1) - media(2)])

    cab = ["conjunto", "ferramenta", "categoria", "casos", "VP", "FP", "FN", "VN",
           "precisao", "precisao_ic95_inf", "precisao_ic95_sup", "recall", "recall_ic95_inf",
           "recall_ic95_sup", "fpr", "f1", "score_benchmark"]
    with open("resultados/metricas_por_categoria.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(cab)
        for l in linhas:
            w.writerow([f"{x:.4f}" if isinstance(x, float) else x for x in l])

    nomes = list(predicoes)
    with open("resultados/predicoes.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["teste", "categoria", "vulneravel"] + nomes)
        for t in sorted(gab):
            w.writerow([t, gab[t]["categoria"], gab[t]["real"]] +
                       [("" if t not in predicoes[n] else predicoes[n][t]) for n in nomes])

    with open("resultados/mcnemar.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ferramenta_A", "ferramenta_B", "casos", "so_A_acerta", "so_B_acerta", "p_valor"])
        for i in range(len(nomes)):
            for j in range(i + 1, len(nomes)):
                a, b = nomes[i], nomes[j]
                ts = cobertura[a] & cobertura[b]
                so_a = sum(1 for t in ts if (predicoes[a][t] == gab[t]["real"]) and (predicoes[b][t] != gab[t]["real"]))
                so_b = sum(1 for t in ts if (predicoes[b][t] == gab[t]["real"]) and (predicoes[a][t] != gab[t]["real"]))
                w.writerow([a, b, len(ts), so_a, so_b, f"{mcnemar_exato(so_a, so_b):.4g}"])

    print("\n".join(notas))
    print(f"\n{'conjunto':<15}{'ferramenta':<12}{'casos':>6}{'precisão':>10}{'recall':>9}{'FPR':>8}{'F1':>8}{'score':>8}")
    for l in linhas:
        if l[2] == "TOTAL":
            print(f"{l[0]:<15}{l[1]:<12}{l[3]:>6}{l[8]:>10.3f}{l[11]:>9.3f}{l[14]:>8.3f}{l[15]:>8.3f}{l[16]:>8.3f}")
    print("\nArquivos gravados em resultados/: metricas_por_categoria.csv, predicoes.csv, mcnemar.csv")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])
