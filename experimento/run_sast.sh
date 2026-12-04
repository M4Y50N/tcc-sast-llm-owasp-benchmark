#!/usr/bin/env bash
# Roda as ferramentas SAST sobre o OWASP Benchmark dentro do Docker.
# Uso:  bash run_sast.sh            (Semgrep e CodeQL)
#       bash run_sast.sh semgrep    (só Semgrep, alguns minutos)
#       bash run_sast.sh codeql     (só CodeQL, por volta de 1 hora)
# Saída: resultados/semgrep.sarif, resultados/codeql.sarif e o tempo de cada execução.
set -euo pipefail
cd "$(dirname "$0")"

QUAL="${1:-todas}"
# Memória do CodeQL em MB. Padrão: metade da RAM do computador (mínimo 4 GB).
# Para escolher na mão:  CODEQL_RAM=12000 bash run_sast.sh codeql
TOTAL_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
CODEQL_RAM="${CODEQL_RAM:-$(( TOTAL_MB / 2 > 4096 ? TOTAL_MB / 2 : 4096 ))}"
mkdir -p resultados m2cache .home
DOCKER="docker"; docker info >/dev/null 2>&1 || DOCKER="sudo docker"

# Roda como o seu usuário, para os arquivos gerados não ficarem com dono root
no_container() {
  $DOCKER run --rm --user "$(id -u):$(id -g)" -e HOME=/work/.home \
    -v "$PWD":/work:z -w /work tcc-sast bash -c "$1"
}

if [ "$QUAL" = "todas" ] || [ "$QUAL" = "semgrep" ]; then
  echo "==> Semgrep (p/security-audit)"
  inicio=$SECONDS
  no_container 'semgrep scan --config p/security-audit --metrics=off \
      --sarif --output resultados/semgrep.sarif BenchmarkJava/src/main/java'
  echo "Semgrep: $((SECONDS - inicio)) s em $(date '+%Y-%m-%d %H:%M')" | tee -a resultados/tempos.txt
fi

if [ "$QUAL" = "todas" ] || [ "$QUAL" = "codeql" ]; then
  echo "==> CodeQL: criando o banco a partir da compilação com Maven"
  inicio=$SECONDS
  no_container 'codeql database create codeql-db --language=java --overwrite \
      --source-root BenchmarkJava \
      --command "mvn -B -q -Dmaven.repo.local=/work/m2cache clean compile -DskipTests"'
  echo "==> CodeQL: rodando a suíte java-security-extended (memória: ${CODEQL_RAM} MB)"
  no_container "codeql database analyze codeql-db \
      codeql/java-queries:codeql-suites/java-security-extended.qls \
      --format=sarif-latest --output=resultados/codeql.sarif --threads=0 --ram=${CODEQL_RAM}"
  echo "CodeQL: $((SECONDS - inicio)) s em $(date '+%Y-%m-%d %H:%M')" | tee -a resultados/tempos.txt
fi

echo "Pronto. Arquivos em resultados/:"
ls -lh resultados/*.sarif 2>/dev/null || true
