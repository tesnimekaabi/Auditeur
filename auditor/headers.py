"""Contrôle des en-têtes de sécurité (F2).

Pour ajouter un contrôle : écrire une fonction décorée avec @check("cle")
puis ajouter "cle": points dans la section "headers" de scoring.json.
"""
import re

from .models import Finding

CHECKS = {}


def check(key):
    """Enregistre un contrôle d'en-tête."""
    def register(function):
        CHECKS[key] = function
        return function
    return register


@check("hsts")
def hsts(h, max_pts, config, is_https):
    value = h.get("strict-transport-security", "") if is_https else ""
    if not value:
        return [("HSTS", "Absent : un attaquant peut forcer le HTTP.", max_pts,
                 "haute", "Ajouter Strict-Transport-Security: max-age=31536000; includeSubDomains")]
    out = []
    age = re.search(r'max-age\s*=\s*"?(\d+)', value, re.I)
    if not age or int(age.group(1)) < config["hsts_min_age"]:
        out.append(("HSTS", "max-age absent ou insuffisant.", max_pts / 2, "moyenne",
                    f"Utiliser max-age >= {config['hsts_min_age']}."))
    if "includesubdomains" not in value.lower():
        out.append(("HSTS", "includeSubDomains absent.", max_pts / 4, "faible",
                    "Ajouter includeSubDomains."))
    return out


@check("csp")
def csp(h, max_pts, config, is_https):
    value = h.get("content-security-policy", "").lower()
    if not value:
        return [("CSP", "Absente : risque accru de XSS.", max_pts, "haute",
                 "Définir une CSP, par exemple default-src 'self'.")]
    directives = {}
    for part in re.split(r"[;,]", value):
        words = part.split()
        if words:
            directives.setdefault(words[0], words[1:])
    out = []
    every = [token for tokens in directives.values() for token in tokens]
    for keyword, share in (("'unsafe-inline'", 0.4), ("'unsafe-eval'", 0.3)):
        if keyword in every:
            out.append(("CSP", f"Contient {keyword}.", max_pts * share, "moyenne",
                        f"Retirer {keyword} (utiliser des nonces ou des hachages)."))
    sensitive = ("default-src", "script-src", "object-src", "frame-src", "connect-src")
    wildcard = any(t in ("*", "http:", "https:")
                   for d in sensitive for t in directives.get(d, []))
    if wildcard or not ({"default-src", "script-src"} & directives.keys()):
        out.append(("CSP", "Sources trop permissives ou scripts non restreints.",
                    max_pts * 0.3, "moyenne", "Lister explicitement les sources autorisées."))
    return out


@check("xcto")
def xcto(h, max_pts, config, is_https):
    if h.get("x-content-type-options", "").strip().lower() == "nosniff":
        return []
    return [("X-Content-Type-Options", "nosniff absent : détection MIME possible.",
             max_pts, "moyenne", "Ajouter X-Content-Type-Options: nosniff")]


@check("frame")
def frame(h, max_pts, config, is_https):
    ancestors = re.search(r"frame-ancestors([^;,]*)",
                          h.get("content-security-policy", "").lower())
    if ancestors:
        if not {"*", "http:", "https:"} & set(ancestors.group(1).split()):
            return []
    elif h.get("x-frame-options", "").strip().upper() in ("DENY", "SAMEORIGIN"):
        return []
    return [("Anti-clickjacking", "Pas de protection efficace contre l'inclusion en frame.",
             max_pts, "moyenne", "Ajouter X-Frame-Options: DENY ou frame-ancestors 'none'.")]


@check("referrer")
def referrer(h, max_pts, config, is_https):
    value = h.get("referrer-policy", "").lower()
    advice = "Utiliser Referrer-Policy: strict-origin-when-cross-origin"
    if not value:
        return [("Referrer-Policy", "Absent.", max_pts, "faible", advice)]
    if value.split(",")[-1].strip() in ("unsafe-url", "no-referrer-when-downgrade"):
        return [("Referrer-Policy", "Politique trop permissive.", max_pts / 2, "faible", advice)]
    return []


@check("permissions")
def permissions(h, max_pts, config, is_https):
    value = h.get("permissions-policy", "")
    advice = "Ajouter Permissions-Policy: camera=(), microphone=(), geolocation=()"
    if not value:
        return [("Permissions-Policy", "Absent.", max_pts, "faible", advice)]
    if re.search(r"=\s*\*", value):
        return [("Permissions-Policy", "Autorisation avec joker.", max_pts / 2, "faible", advice)]
    return []


@check("leak")
def leak(h, max_pts, config, is_https):
    out = []
    server = h.get("server", "")
    if re.search(r"\d+\.\d+", server):
        out.append(("Server", f"Version révélée : {server}", max_pts * 0.6, "moyenne",
                    "Masquer la version (server_tokens off, ServerTokens Prod)."))
    elif re.search(r"apache|nginx|iis|php|express|openresty|litespeed|tomcat|jetty",
                   server, re.I):
        out.append(("Server", f"Technologie révélée : {server}", max_pts * 0.2, "faible",
                    "Supprimer ou généraliser l'en-tête Server."))
    if "x-powered-by" in h:
        out.append(("X-Powered-By", f"Technologie révélée : {h['x-powered-by']}",
                    max_pts * 0.4, "faible", "Supprimer l'en-tête X-Powered-By."))
    return out


def check_headers(headers, config, is_https=True):
    """Retourne les constats pour les en-têtes d'une réponse."""
    h = {k.lower(): v for k, v in headers.items()}
    findings = []
    for key, max_pts in config["headers"].items():
        for control, message, lost, severity, advice in CHECKS[key](h, max_pts, config, is_https):
            findings.append(Finding("headers", control, message, lost, severity, advice))
    return findings
