"""Funções compartilhadas pelos scripts do experimento (gabarito, CWEs e anonimização)."""
import csv
import os
import re

BENCH = "BenchmarkJava"
GABARITO = os.path.join(BENCH, "expectedresults-1.2.csv")
TESTCODE = os.path.join(BENCH, "src/main/java/org/owasp/benchmark/testcode")

# Categoria do OWASP Benchmark -> CWEs aceitos como acerto.
# O primeiro de cada lista é o CWE oficial do gabarito; os demais são CWEs equivalentes
# que as ferramentas costumam usar para a mesma falha. Documente esta tabela no TCC.
EQUIVALENCIAS = {
    "cmdi":         {78, 77, 88},
    "crypto":       {327, 326},
    "hash":         {328, 327, 916},
    "ldapi":        {90},
    "pathtraver":   {22, 23, 36, 73},
    "securecookie": {614, 315, 1004},
    "sqli":         {89, 564, 943},
    "trustbound":   {501},
    "weakrand":     {330, 338},
    "xpathi":       {643},
    "xss":          {79, 80, 83},
}

RE_TESTE = re.compile(r"BenchmarkTest\d{5}")
RE_CWE = re.compile(r"cwe[-_/ ]?0*(\d+)", re.IGNORECASE)


def carregar_gabarito(caminho=GABARITO):
    """Retorna {teste: {"categoria": str, "real": bool, "cwe": int}}."""
    gab = {}
    with open(caminho, encoding="utf-8") as f:
        for linha in csv.reader(f):
            if not linha or linha[0].startswith("#"):
                continue
            teste, cat, real, cwe = (c.strip() for c in linha[:4])
            gab[teste] = {"categoria": cat, "real": real.lower() == "true", "cwe": int(cwe)}
    return gab


def cwes_do_texto(texto):
    return {int(n) for n in RE_CWE.findall(texto or "")}


def cwe_do_campo(valor):
    """Lê o campo "cwe" da resposta do LLM: aceita "CWE-89", "CWE-89 SQL injection", "89" ou 89."""
    texto = str(valor or "").strip()
    cwes = cwes_do_texto(texto)
    if not cwes:
        m = re.match(r"0*(\d{1,4})\b", texto)
        if m:
            cwes = {int(m.group(1))}
    return cwes


def acerta_categoria(cwes, categoria):
    return bool(set(cwes) & EQUIVALENCIAS[categoria])


def codigo_anonimizado(teste):
    """Lê o arquivo do caso de teste e remove pistas da categoria (comentários e a URL do servlet)."""
    with open(os.path.join(TESTCODE, teste + ".java"), encoding="utf-8") as f:
        codigo = f.read()
    codigo = re.sub(r"/\*.*?\*/", "", codigo, flags=re.DOTALL)           # comentários de bloco
    codigo = re.sub(r"(?m)^\s*//.*\n", "", codigo)                       # linhas só de comentário
    codigo = re.sub(r'@WebServlet\(\s*value\s*=\s*"[^"]*"',               # "/sqli-00/BenchmarkTest00001"
                    f'@WebServlet(value = "/{teste}"', codigo)
    return re.sub(r"\n{3,}", "\n\n", codigo).strip() + "\n"
