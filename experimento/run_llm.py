#!/usr/bin/env python3
"""Roda o LLM local (Ollama) sobre os casos do OWASP Benchmark.

Piloto (20 casos, para medir o tempo):
    python3 run_llm.py --amostra 20 --saida resultados/llm_piloto.jsonl
Base completa:
    python3 run_llm.py
Amostra estratificada (se a base completa for lenta demais):
    python3 run_llm.py --amostra 503

Pode interromper com Ctrl+C e rodar o mesmo comando de novo: ele continua de onde parou.
Se o Ollama falhar 3 vezes seguidas, o script para sozinho (sem gravar o caso que falhou).
Para refazer só os casos que deram erro de comunicação numa rodada anterior:
    python3 run_llm.py --refazer-erros
Cada linha do .jsonl guarda a resposta bruta do modelo, para auditoria.
"""
import argparse
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict

from benchmark_comum import carregar_gabarito, codigo_anonimizado

SISTEMA = """You are a static application security testing (SAST) analyzer.
Analyze the Java servlet below and report only real, exploitable security weaknesses:
untrusted input reaching a dangerous sink without adequate sanitization, or insecure
use of cryptography, hashing, randomness or cookies.
Consider only these weakness types:
CWE-78 OS command injection; CWE-327 broken or risky cryptographic algorithm;
CWE-328 weak hash; CWE-90 LDAP injection; CWE-22 path traversal;
CWE-614 sensitive cookie without the Secure flag; CWE-89 SQL injection;
CWE-501 trust boundary violation; CWE-330 insufficiently random values;
CWE-643 XPath injection; CWE-79 cross-site scripting.
If the code is not vulnerable to any of them, return an empty list.
Answer only with JSON in the requested format."""

ESQUEMA = {
    "type": "object",
    "properties": {
        "vulnerabilities": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "cwe": {"type": "string"},
                    "line": {"type": "integer"},
                    "reason": {"type": "string"},
                },
                "required": ["cwe", "reason"],
            },
        }
    },
    "required": ["vulnerabilities"],
}


def amostra_estratificada(gab, n, semente):
    """Amostra proporcional por (categoria, vulnerável ou não), com semente fixa."""
    estratos = defaultdict(list)
    for t, g in sorted(gab.items()):
        estratos[(g["categoria"], g["real"])].append(t)
    rng = random.Random(semente)
    total = len(gab)
    escolhidos = []
    for chave in sorted(estratos):
        itens = estratos[chave]
        k = max(1, round(n * len(itens) / total))
        escolhidos += rng.sample(itens, min(k, len(itens)))
    rng.shuffle(escolhidos)
    return sorted(escolhidos[:n])


def perguntar(url, modelo, codigo, semente, ctx, timeout):
    corpo = {
        "model": modelo,
        "stream": False,
        "format": ESQUEMA,
        "messages": [
            {"role": "system", "content": SISTEMA},
            {"role": "user", "content": "```java\n" + codigo + "```"},
        ],
        "options": {"temperature": 0, "seed": semente, "num_ctx": ctx},
    }
    req = urllib.request.Request(url + "/api/chat", data=json.dumps(corpo).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--modelo", default="qwen2.5-coder:7b")
    p.add_argument("--amostra", type=int, default=0, help="0 = base completa")
    p.add_argument("--semente", type=int, default=42)
    p.add_argument("--saida", default="resultados/llm_respostas.jsonl")
    p.add_argument("--ollama", default="http://localhost:11434")
    p.add_argument("--ctx", type=int, default=8192)
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("--refazer-erros", action="store_true",
                   help="remove do arquivo os casos com erro de comunicação e roda-os de novo")
    a = p.parse_args()

    gab = carregar_gabarito()
    testes = amostra_estratificada(gab, a.amostra, a.semente) if a.amostra else sorted(gab)
    os.makedirs(os.path.dirname(a.saida) or ".", exist_ok=True)
    if a.amostra:
        with open(a.saida.replace(".jsonl", "_casos.txt"), "w") as f:
            f.write("\n".join(testes) + "\n")

    registros = []
    if os.path.exists(a.saida):
        with open(a.saida) as f:
            registros = [json.loads(l) for l in f if l.strip()]
    if a.refazer_erros:
        bons = [r for r in registros if not r.get("erro")]
        print(f"Removendo {len(registros) - len(bons)} casos com erro de comunicação para refazer.")
        os.replace(a.saida, a.saida + ".bak")
        with open(a.saida, "w") as f:
            for r in bons:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        registros = bons
    com_erro = sum(1 for r in registros if r.get("erro"))
    if com_erro and not a.refazer_erros:
        print(f"Atenção: {com_erro} casos já gravados têm erro de comunicação. Use --refazer-erros para refazê-los.")

    feitos = {r["teste"] for r in registros}
    pendentes = [t for t in testes if t not in feitos]
    print(f"{len(testes)} casos, {len(feitos & set(testes))} já feitos, {len(pendentes)} pendentes. Modelo: {a.modelo}")

    inicio, falhas_seguidas = time.time(), 0
    with open(a.saida, "a") as out:
        for i, t in enumerate(pendentes, 1):
            codigo = codigo_anonimizado(t)
            reg = {"teste": t, "modelo": a.modelo, "semente": a.semente}
            t0, ultimo_erro = time.time(), None
            for tentativa in range(3):
                try:
                    r = perguntar(a.ollama, a.modelo, codigo, a.semente, a.ctx, a.timeout)
                    bruto = r["message"]["content"]
                    reg["bruto"] = bruto
                    try:
                        reg["vulnerabilidades"] = json.loads(bruto).get("vulnerabilities", [])
                        reg["valido"] = True
                    except (json.JSONDecodeError, AttributeError):
                        reg["vulnerabilidades"], reg["valido"] = [], False
                    reg["tokens_entrada"] = r.get("prompt_eval_count")
                    reg["tokens_saida"] = r.get("eval_count")
                    ultimo_erro = None
                    break
                except urllib.error.HTTPError as e:
                    ultimo_erro = f"HTTP {e.code}: {e.read().decode(errors='replace')[:300]}"
                except Exception as e:  # rede, timeout, Ollama fora do ar
                    ultimo_erro = f"{type(e).__name__}: {e}"
                time.sleep(5 * (tentativa + 1))  # dá tempo de o Ollama se recuperar
            if ultimo_erro:
                falhas_seguidas += 1
                print(f"\n[erro] {t}: {ultimo_erro}")
                if falhas_seguidas >= 3:
                    print("\nO Ollama falhou em 3 casos seguidos. Parei sem gravar esses casos.\n"
                          "Confira 'ollama ps' e 'journalctl -u ollama --no-pager | tail -50',\n"
                          "e rode o mesmo comando de novo para continuar.")
                    sys.exit(1)
                continue
            falhas_seguidas = 0
            reg["segundos"] = round(time.time() - t0, 2)
            out.write(json.dumps(reg, ensure_ascii=False) + "\n")
            out.flush()
            media = (time.time() - inicio) / i
            restante = media * (len(pendentes) - i) / 60
            sys.stdout.write(f"\r{i}/{len(pendentes)}  {media:.1f} s/caso  faltam ~{restante:.0f} min   ")
            sys.stdout.flush()
    print("\nPronto:", a.saida)


if __name__ == "__main__":
    main()
