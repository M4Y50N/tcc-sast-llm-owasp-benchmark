# SAST e modelos de linguagem no OWASP Benchmark

Material de reprodução do Trabalho de Conclusão de Curso **"Ferramentas de Análise Estática (SAST) e Modelos de Linguagem na Detecção de Vulnerabilidades de Software: uma avaliação comparativa no OWASP Benchmark"**, de Mayson Petherson Reis Azevedo (Bacharelado em Ciência da Computação, IFS – Campus Itabaiana, 2026), sob orientação do Prof. Me. Marlos Tacio Silva.

O experimento compara **CodeQL**, **Semgrep** e o modelo aberto **Qwen2.5-Coder 7B** (executado localmente via Ollama) nos 2.740 casos do **OWASP Benchmark v1.2**, com o mesmo critério de acerto e as mesmas métricas para as três abordagens.

## Estrutura

| Pasta | Conteúdo |
|---|---|
| `experimento/` | Ambiente (Dockerfile, `setup.sh`), execução das ferramentas SAST (`run_sast.sh`) e do modelo (`run_llm.py`), anonimização e pontuação (`benchmark_comum.py`, `pontuar.py`) |
| `resultados/` | Saídas brutas (SARIF do CodeQL e do Semgrep, respostas do modelo em JSONL) e resultados da pontuação |
| `analise/` | Análises complementares do Capítulo 5: combinações, critério binário e IC 95% do score |
| `figuras/` | Figuras do Capítulo 5 e o fluxograma do experimento |
| `revisao/` | Dados da revisão sistemática (Capítulo 3) |

O código do OWASP Benchmark **não** está incluído. O experimento usou o repositório oficial
[OWASP-Benchmark/BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava) no commit `10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17`.
O `setup.sh` clona a versão mais recente; para usar exatamente o mesmo commit, rode depois dele:

```bash
cd experimento
git -C BenchmarkJava fetch --depth 1 origin 10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17
git -C BenchmarkJava checkout 10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17
```

## Versões utilizadas

| Item | Versão e configuração |
|---|---|
| CodeQL | 2.27.5, suíte `java-security-extended` (`codeql/java-queries` 1.12.1) |
| Semgrep | 1.186.0, conjunto de regras `p/security-audit` |
| Modelo | `qwen2.5-coder:7b` via Ollama 0.40.17; temperatura 0, semente 42, contexto de 8.192 tokens, saída em JSON com esquema |
| Java e Maven | OpenJDK 17.0.21.1; Maven 3.6.3 (imagem `eclipse-temurin:17-jdk-jammy`) |
| Máquina | AMD Radeon RX 9060 XT (16 GB), Nobara Linux 44 |

O registro completo está em `resultados/versoes.txt`.

## Como reproduzir

```bash
cd experimento
bash setup.sh            # instala Docker e Ollama, baixa o Benchmark e monta a imagem
bash run_sast.sh         # CodeQL e Semgrep -> resultados/codeql.sarif, resultados/semgrep.sarif

# modelo de linguagem (fora do Docker, direto no Ollama)
python3 run_llm.py --amostra 20 --saida resultados/llm_piloto.jsonl   # piloto
python3 run_llm.py                                                     # base completa
python3 run_llm.py --refazer-erros                                     # repete só os casos que falharam

# pontuação
python3 pontuar.py resultados/semgrep.sarif resultados/codeql.sarif resultados/llm_respostas.jsonl
```

Para refazer só as análises a partir das saídas já incluídas em `resultados/`:

```bash
mkdir -p experimento/BenchmarkJava
curl -L -o experimento/BenchmarkJava/expectedresults-1.2.csv \
  https://raw.githubusercontent.com/OWASP-Benchmark/BenchmarkJava/10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17/expectedresults-1.2.csv
(cd experimento && python3 pontuar.py ../resultados/semgrep.sarif ../resultados/codeql.sarif ../resultados/llm_respostas.jsonl)
python3 analise/analise_complementar.py
```

## Critério de acerto

Um caso conta como detectado quando a ferramenta aponta, **no arquivo do caso**, um CWE equivalente ao da categoria. A tabela de equivalências está em `experimento/benchmark_comum.py` (por exemplo, injeção de comando aceita CWE-78, 77 e 88). Antes de ser enviado ao modelo, o código de cada caso é anonimizado: os comentários são removidos e o caminho do servlet, que indica a categoria, é substituído pelo nome da classe.

## Arquivos de resultado

| Arquivo | Conteúdo |
|---|---|
| `codeql.sarif`, `semgrep.sarif` | Alertas brutos das ferramentas SAST |
| `llm_respostas.jsonl`, `llm_piloto.jsonl` | Resposta bruta do modelo para cada caso (CWE, linha e justificativa) |
| `predicoes.csv` | Veredito de cada abordagem em cada caso |
| `metricas_por_categoria.csv` | VP, FP, FN, VN, precisão, recall, FPR, F1 e score, com IC 95% de Wilson |
| `mcnemar.csv` | Teste exato de McNemar entre pares de abordagens |
| `combinacoes.json` | Combinações por união, interseção e maioria |
| `criterio_binario.json` | Métricas contando qualquer alerta no arquivo, sem olhar o CWE |
| `score_ic.json` | Score Benchmark com IC 95% de Newcombe, por ferramenta e categoria |

## Resultado principal

| Abordagem | Precisão | Recall | FPR | Score Benchmark |
|---|---|---|---|---|
| CodeQL | 0,727 | 1,000 | 0,401 | 0,599 |
| Semgrep | 0,705 | 0,865 | 0,386 | 0,479 |
| Qwen2.5-Coder 7B | 0,554 | 0,893 | 0,768 | 0,126 |
| CodeQL E Semgrep (interseção) | 0,797 | 0,865 | 0,235 | 0,630 |
