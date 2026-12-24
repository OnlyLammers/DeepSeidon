# ai/client.py — Cliente OpenRouter simples com retry e cache
import json
import re
import requests
from config import API_URL, MODELO, carregar_config

# Cache em memória por hash do prompt
_CACHE = {}


def _hash_prompt(sistema: str, usuario: str) -> str:
    import hashlib
    return hashlib.sha256((sistema + "||" + usuario).encode()).hexdigest()


def pedir_json(prompt_sistema: str, prompt_usuario: str, timeout: int = 120) -> dict:
    """
    Envia prompt ao OpenRouter e retorna dict extraído do JSON na resposta.
    Retry 2x em erro de rede/5xx. Em falha, retorna {}.
    """
    chave = _hash_prompt(prompt_sistema, prompt_usuario)
    if chave in _CACHE:
        return _CACHE[chave]

    try:
        cfg = carregar_config()
        api_key = cfg.get("api_key", "")
    except Exception:
        return {}

    if not api_key:
        return {}

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "http://localhost",
        "X-Title": "DeepSeidon",
    }
    payload = {
        "model": MODELO,
        "messages": [
            {"role": "system", "content": prompt_sistema},
            {"role": "user", "content": prompt_usuario},
        ],
    }

    for tentativa in range(2):
        try:
            r = requests.post(API_URL, headers=headers, json=payload, timeout=timeout)
            if r.status_code >= 500 and tentativa < 1:
                continue
            r.raise_for_status()
            dados = r.json()
            conteudo = dados["choices"][0]["message"].get("content") or ""
            match = re.search(r"\{.*\}", conteudo, re.DOTALL)
            if not match:
                return {}
            obj = json.loads(match.group(0))
            _CACHE[chave] = obj
            return obj
        except Exception:
            if tentativa < 1:
                continue
            return {}

    return {}