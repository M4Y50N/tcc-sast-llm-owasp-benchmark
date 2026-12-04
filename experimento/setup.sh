#!/usr/bin/env bash
# Prepara o ambiente do experimento do TCC no Linux.
# Uso:  bash setup.sh
# Instala Docker, Git e Ollama (se faltarem), baixa o modelo, clona o OWASP Benchmark
# e monta a imagem Docker com CodeQL + Semgrep. Pode rodar de novo sem problema.
set -euo pipefail
cd "$(dirname "$0")"

MODELO="${MODELO:-qwen2.5-coder:7b}"
mkdir -p resultados

log()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
aviso(){ printf '\033[1;33m[aviso] %s\033[0m\n' "$*"; }

instalar_pacote() {
  if   command -v apt-get >/dev/null; then sudo apt-get update -qq && sudo apt-get install -y "$@"
  elif command -v dnf     >/dev/null; then sudo dnf install -y "$@"
  elif command -v pacman  >/dev/null; then sudo pacman -Sy --needed --noconfirm "$@"
  elif command -v zypper  >/dev/null; then sudo zypper install -y "$@"
  else echo "Gerenciador de pacotes não reconhecido. Instale manualmente: $*"; exit 1
  fi
}

# 1. Git e curl
for p in git curl; do
  command -v "$p" >/dev/null || { log "Instalando $p"; instalar_pacote "$p"; }
done

# 2. Docker
if ! command -v docker >/dev/null; then
  log "Instalando Docker"
  . /etc/os-release
  if [[ " $ID $ID_LIKE " == *" fedora "* || "$ID" == "nobara" ]]; then
    # Fedora e derivadas (Nobara): pacote moby-engine dos repositórios do Fedora
    sudo dnf install -y moby-engine
  elif command -v pacman >/dev/null; then
    instalar_pacote docker
  else
    curl -fsSL https://get.docker.com | sudo sh
  fi
  sudo systemctl enable --now docker
  sudo groupadd -f docker
  sudo usermod -aG docker "$USER"
  aviso "Você foi adicionado ao grupo docker. Depois de terminar, saia e entre de novo na sessão para usar docker sem sudo."
fi
DOCKER="docker"; docker info >/dev/null 2>&1 || DOCKER="sudo docker"

# 3. Ollama (instalado no sistema para usar a GPU AMD via ROCm)
if ! command -v ollama >/dev/null; then
  log "Instalando Ollama"
  curl -fsSL https://ollama.com/install.sh | sh
fi
sudo systemctl enable --now ollama 2>/dev/null || true
sleep 3

log "Baixando o modelo $MODELO (alguns GB, pode demorar)"
ollama pull "$MODELO"

log "Testando se o modelo roda na GPU"
ollama run "$MODELO" "Responda apenas: ok" >/dev/null
ollama ps | tee resultados/ollama_ps.txt
if grep -q "100% CPU" resultados/ollama_ps.txt; then
  aviso "O modelo está rodando na CPU, não na GPU. Funciona, mas fica bem mais lento. Me mande a saída de 'ollama ps' e de 'journalctl -u ollama --no-pager | tail -50'."
else
  echo "GPU em uso (confira a coluna PROCESSOR acima)."
fi

# 4. OWASP Benchmark
if [ ! -d BenchmarkJava ]; then
  log "Clonando o OWASP Benchmark"
  git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git
fi
[ -f BenchmarkJava/expectedresults-1.2.csv ] || aviso "Não encontrei BenchmarkJava/expectedresults-1.2.csv. Me avise antes de seguir."

# 5. Imagem Docker com CodeQL + Semgrep
log "Montando a imagem Docker (baixa o CodeQL, ~1 GB)"
$DOCKER build -t tcc-sast .

# 6. Registro de versões (vai para a metodologia)
log "Registrando versões"
{
  echo "Data de preparo: $(date '+%Y-%m-%d %H:%M')"
  echo "Sistema: $(. /etc/os-release && echo "$PRETTY_NAME") | kernel $(uname -r)"
  echo "OWASP Benchmark commit: $(git -C BenchmarkJava rev-parse HEAD)"
  echo "Ollama: $(ollama --version 2>/dev/null | tail -1)"
  echo "Modelo: $(ollama list | grep "${MODELO%%:*}" | head -1)"
  $DOCKER run --rm tcc-sast bash -c 'echo "Java: $(java -version 2>&1 | head -1)"; echo "Maven: $(mvn -v | head -1)"; echo "Semgrep: $(semgrep --version)"; echo "CodeQL: $(codeql version --format=terse)"'
} | tee resultados/versoes.txt

log "Pronto. Próximo passo: bash run_sast.sh"
