"""Contrôle des attributs de cookies (F3, barème 4.3)."""
import re

from .models import Finding

SESSION_RE = re.compile(r"sess|sid$|auth|token|jwt|login", re.I)


def parse_cookie(line):
    """Analyse un en-tête Set-Cookie. La valeur du cookie n'est pas conservée."""
    first, *attributes = line.split(";")
    name = first.split("=", 1)[0].strip()
    attrs = {}
    for item in attributes:
        key, _, value = item.strip().partition("=")
        attrs[key.lower()] = value.strip().lower()
    return {"name": name, "attrs": attrs, "session": bool(SESSION_RE.search(name))}


def check_cookies(lines, config):
    """Retourne les constats, ou None si aucun cookie (non applicable)."""
    cookies = {c["name"]: c for c in map(parse_cookie, lines)}
    if not cookies:
        return None
    weights = {n: config["session_weight"] if c["session"] else 1 for n, c in cookies.items()}
    total = sum(weights.values())
    max_pts = config["weights"]["cookies"]
    findings = []
    for name, cookie in cookies.items():
        attrs = cookie["attrs"]
        same = attrs.get("samesite")
        strict_enough = same in ("strict", "lax") or (
            same == "none" and "secure" in attrs and not cookie["session"])
        present = {"secure": "secure" in attrs, "httponly": "httponly" in attrs,
                   "samesite": strict_enough}
        for key, ok in present.items():
            if not ok:
                lost = max_pts * config["cookie_shares"][key] * weights[name] / total
                label = {"secure": "Secure", "httponly": "HttpOnly",
                         "samesite": "SameSite"}[key]
                kind = "de session " if cookie["session"] else ""
                findings.append(Finding(
                    "cookies", f"Cookie {name}", f"Cookie {kind}: {label} absent ou faible.",
                    lost, "haute" if cookie["session"] else "moyenne",
                    f"Définir l'attribut {label}" + ("=Lax ou Strict." if key == "samesite" else ".")))
    return findings
