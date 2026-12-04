# Ambiente das ferramentas SAST do experimento (CodeQL + Semgrep sobre o OWASP Benchmark)
# Build:  docker build -t tcc-sast .
# Se a compilação do Benchmark falhar com JDK 17, tente:  docker build --build-arg JDK=11 -t tcc-sast .

ARG JDK=17
FROM eclipse-temurin:${JDK}-jdk-jammy

# Versões: vazio = mais recente no momento do build.
# Para reproduzir depois, fixe as versões registradas em resultados/versoes.txt, por exemplo:
#   --build-arg SEMGREP_VERSION=1.xx.x
#   --build-arg CODEQL_BUNDLE_URL=https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.xx.x/codeql-bundle-linux64.tar.gz
ARG SEMGREP_VERSION=""
ARG CODEQL_BUNDLE_URL=https://github.com/github/codeql-action/releases/latest/download/codeql-bundle-linux64.tar.gz

RUN apt-get update \
 && apt-get install -y --no-install-recommends maven python3 python3-pip git curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir "semgrep${SEMGREP_VERSION:+==$SEMGREP_VERSION}"

RUN curl -fsSL "$CODEQL_BUNDLE_URL" -o /tmp/codeql.tgz \
 && tar -xzf /tmp/codeql.tgz -C /opt \
 && rm /tmp/codeql.tgz \
 && chmod -R a+rX /opt/codeql

ENV PATH="/opt/codeql:${PATH}"
