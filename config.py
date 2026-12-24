# config.py — Constantes e carregamento de configuração
import os
import json
import getpass

# ===== CONSTANTES =====
API_URL = "https://openrouter.ai/api/v1/chat/completions"
MODELO = "deepseek/deepseek-v4.1-flash-1214"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
PASTA_RELATORIOS = os.path.join(BASE_DIR, "relatorios")

DELAY_ENTRE_REQUESTS = 0.25
TIMEOUT_HTTP = 15
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

# ===== CORES ANSI =====
class C:
    VERMELHO = "\033[91m"
    AMARELO = "\033[93m"
    VERDE = "\033[92m"
    AZUL = "\033[94m"
    CIANO = "\033[96m"
    MAGENTA = "\033[95m"
    NEGRITO = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"
    AZUL_ESCURO = "\033[38;5;19m"
    GELO = "\033[38;5;195m"
    CIANO_CLARO = "\033[38;5;123m"
    AZUL_CLARO = "\033[38;5;75m"
    AZUL_MEDIO = "\033[38;5;33m"
    INDIGO = "\033[38;5;63m"
    VIOLETA = "\033[38;5;99m"
    TURQUESA = "\033[38;5;80m"

    # Aliases para compatibilidade com os outros módulos do scanner.
    CIANO_B = "\033[1;96m"
    AMARELO_D = "\033[38;5;136m"
    CINZA_ESC = "\033[38;5;240m"


def cor_severidade(sev):
    return {"HIGH": C.VERMELHO, "MID": C.AMARELO, "LOW": C.VERDE}.get(sev, C.RESET)


def carregar_config() -> dict:
    """Lê config.json ou solicita a chave OpenRouter na primeira utilização."""
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg = json.load(f)
                if cfg.get("api_key"):
                    return cfg
        except Exception:
            pass

    print("=" * 50)
    print("Configuração inicial — OpenRouter")
    print("=" * 50)
    print("Obtenha sua chave em: https://openrouter.ai/keys")
    api_key = getpass.getpass("Cole sua chave API do OpenRouter: ").strip()
    if not api_key:
        raise ValueError("Chave API não pode ser vazia!")

    fd = os.open(CONFIG_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"api_key": api_key}, f, indent=2)
    print(f"{C.VERDE}✓ Chave salva em '{CONFIG_FILE}'.{C.RESET}\n")
    return {"api_key": api_key}


def garantir_pasta_relatorios() -> None:
    """Cria a pasta de relatórios se não existir."""
    os.makedirs(PASTA_RELATORIOS, exist_ok=True)
