"""Audit complet d'un site, avec gestion des cas particuliers (F10)."""
import logging
import re
import socket
from urllib.parse import urlsplit

from . import certificate, fetch, scoring, tls
from .cookies import check_cookies
from .headers import check_headers
from .models import Finding, SiteResult

log = logging.getLogger("auditeur")


def parse_target(target):
    """Valide la cible et retourne (hôte, url_https, url_http, port_https)."""
    text = target.strip()
    parts = urlsplit(text if "://" in text else "https://" + text)
    if parts.scheme not in ("http", "https") or parts.username or not parts.hostname:
        raise ValueError("URL invalide")
    host = parts.hostname.encode("idna").decode("ascii")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", host):
        raise ValueError("nom d'hôte invalide")
    port = parts.port  # lève ValueError si hors limites
    https_port = port if port and parts.scheme == "https" else 443
    http_port = port if port and parts.scheme == "http" else 80
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return (host, f"https://{host}:{https_port}{path}",
            f"http://{host}:{http_port}{path}", https_port)


def audit_site(target, config, timeout=8.0, delay=0.3):
    """Audite une cible sans jamais propager d'exception."""
    result = SiteResult(target)
    try:
        _audit(result, config, timeout, delay)
    except (ValueError, UnicodeError, socket.gaierror) as error:
        result.evaluated, result.error = False, f"Cible invalide ou erreur DNS : {error}"
    except Exception as error:  # un site ne doit pas interrompre les autres
        log.exception("Erreur sur %s", target)
        result.evaluated, result.error = False, f"Erreur inattendue : {error}"
    return result


def _audit(result, config, timeout, delay):
    host, https_url, http_url, port = parse_target(result.target)
    socket.getaddrinfo(host, port)

    result.tls_versions, best, label = tls.probe_all(host, port, timeout)
    has_https = best is not None
    legacy = (host, port) if label in tls.OBSOLETE else None
    secure = fetch.follow(https_url, timeout, delay, legacy) if has_https else None
    plain = fetch.follow(http_url, timeout, delay, legacy)
    silent = [v for v, status in result.tls_versions.items()
              if status == tls.UNTESTABLE and tls.client_can_offer(v)]
    if silent:
        result.notes.append("Problème réseau (pas de réponse) pour " + ", ".join(silent)
                            + " : relancer avec --timeout 20 --workers 2.")

    main = secure if has_https else plain
    if not main["ok"]:
        result.evaluated = False
        result.error = f"site injoignable ({main['error'] or 'aucune réponse'})"
        return

    is_https = has_https and main["urls"][-1].startswith("https://")
    findings = check_headers(main["headers"], config, is_https)
    cookie_findings = check_cookies(main["cookies"] + (plain["cookies"] if has_https else []),
                                    config)
    findings += cookie_findings or []

    invalid = []
    if has_https:
        result.cipher = best["cipher"]
        result.certificate = certificate.inspect(best["der"], host)
        chain = certificate.chain_error(host, port, label, timeout)
        if chain is None:
            result.notes.append("Chaîne de confiance non vérifiée (problème réseau) : "
                                "aucun point retiré, relancer l'audit.")
        cert_findings, invalid = certificate.check_certificate(result.certificate, chain, config)
        findings += cert_findings
        old = [v for v in tls.OBSOLETE if result.tls_versions[v] == tls.ACCEPTED]
        if old:
            full = label in tls.OBSOLETE
            findings.append(Finding(
                "cert_tls", "Version TLS", "Versions obsolètes acceptées : " + ", ".join(old),
                config["cert_tls"]["version"] * (1 if full else 0.5),
                "haute", "N'autoriser que TLS 1.2 et TLS 1.3."))
    else:
        findings.append(Finding("cert_tls", "HTTPS", "Aucune poignée de main TLS possible.",
                                config["weights"]["cert_tls"], "haute", "Activer HTTPS."))

    kind = fetch.classify_redirect(plain["urls"], plain["codes"]) if has_https else "none"
    points = config["redirect"]
    lost = max(points.values()) - points.get(kind, 0)
    if lost:
        message = {"none": "Pas de redirection valable vers HTTPS (ou port 80 inaccessible).",
                   "temporary": "Redirection temporaire (302/303/307).",
                   "indirect": "Saut intermédiaire, autre domaine ou retour en HTTP."}[kind]
        findings.append(Finding("redirect", "HTTP vers HTTPS", message, lost,
                                "haute" if kind == "none" else "moyenne",
                                "Rediriger directement en 301 vers https:// sur le même domaine."))

    for response in filter(None, (secure, plain)):
        chain_text = " -> ".join(response["urls"])
        if response["loop"]:
            result.notes.append(f"Boucle ou plus de 5 redirections : {chain_text}")
        if len({fetch.base_domain(u) for u in response["urls"]}) > 1:
            result.notes.append(f"Redirection vers un autre domaine : {chain_text}")
        schemes = [urlsplit(u).scheme for u in response["urls"]]
        if ("https", "http") in zip(schemes, schemes[1:]):
            result.notes.append(f"Retour en HTTP : {chain_text}")
        if response["unverified"]:
            result.notes.append("Certificat rejeté : en-têtes lus sans vérification.")
    result.notes = list(dict.fromkeys(result.notes))

    result.findings = findings
    (result.score, result.grade, result.categories, result.normalized,
     result.cap_reason) = scoring.compute(findings, config, has_https,
                                          cookie_findings is not None, bool(invalid))
