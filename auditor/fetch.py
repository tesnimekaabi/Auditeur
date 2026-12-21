"""Requêtes HTTP et suivi manuel des redirections (F6)."""
import ssl
import time
import warnings
from urllib.parse import urljoin, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.exceptions import InsecureRequestWarning

USER_AGENT = "AuditeurConfigSecurite/1.0 (projet universitaire, non intrusif)"
MAX_REDIRECTS = 5


class LegacyAdapter(HTTPAdapter):
    """Pour un serveur limité à TLS 1.0/1.1 ; la vérification du certificat reste active."""

    def __init__(self, verify=True):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if not verify:
            self.context.check_hostname = False
            self.context.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            self.context.minimum_version = ssl.TLSVersion.TLSv1
        self.context.set_ciphers("ALL:@SECLEVEL=0")
        super().__init__()

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, ssl_context=self.context, **kwargs)


def mount_legacy(session, origin, verify):
    """Applique l'adaptateur au seul serveur audité."""
    if origin:
        host, port = origin
        adapter = LegacyAdapter(verify)
        session.mount(f"https://{host}:{port}/", adapter)
        if port == 443:
            session.mount(f"https://{host}/", adapter)


def follow(url, timeout, delay=0.3, legacy=None):
    """Suit les redirections. Les corps de réponse ne sont jamais téléchargés."""
    result = {"urls": [url], "codes": [], "headers": {}, "cookies": [],
              "ok": False, "loop": False, "error": "", "unverified": False}
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    mount_legacy(session, legacy, True)
    for hop in range(MAX_REDIRECTS + 1):
        if hop:
            time.sleep(delay)
        try:
            try:
                response = session.get(url, timeout=timeout, allow_redirects=False, stream=True)
            except requests.exceptions.SSLError:
                # Certificat invalide (signalé ailleurs) : relecture des seuls en-têtes.
                result["unverified"] = True
                session.cookies.clear()
                mount_legacy(session, legacy, False)
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", InsecureRequestWarning)
                    response = session.get(url, timeout=timeout, allow_redirects=False,
                                           stream=True, verify=False)
        except requests.RequestException as error:
            result["error"] = type(error).__name__
            result["ok"] = False
            return result
        with response:
            result["ok"] = True
            result["headers"] = dict(response.headers)
            result["cookies"] += response.raw.headers.getlist("Set-Cookie")
            result["codes"].append(response.status_code)
            location = response.headers.get("Location")
            if response.status_code not in (301, 302, 303, 307, 308) or not location:
                return result
        url = urljoin(url, location)
        if urlsplit(url).scheme not in ("http", "https"):
            result["error"] = "redirection vers un schéma non pris en charge"
            return result
        result["urls"].append(url)
    result["loop"] = True
    return result


def base_domain(url):
    """Nom d'hôte sans le préfixe www."""
    return (urlsplit(url).hostname or "").removeprefix("www.")


def classify_redirect(urls, codes):
    """Retourne : permanent, temporary, indirect ou none."""
    schemes = [urlsplit(u).scheme for u in urls]
    if schemes[-1] != "https" or "https" not in schemes[1:]:
        return "none"
    first = schemes.index("https")
    downgrade = "http" in schemes[first:]
    other_domain = any(base_domain(u) != base_domain(urls[0]) for u in urls[:first + 1])
    if first > 1 or downgrade or other_domain:
        return "indirect"
    return "permanent" if codes[0] in (301, 308) else "temporary"
