"""Chargement du barème JSON."""
import json
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "scoring.json"


def load_config(path=None):
    """Charge le barème par défaut puis applique le fichier de l'utilisateur."""
    config = json.loads(DEFAULT_PATH.read_text(encoding="utf-8"))
    if path:
        user = json.loads(Path(path).read_text(encoding="utf-8"))
        for key, value in user.items():
            if isinstance(value, dict):
                config[key].update(value)
            else:
                config[key] = value
    return config
