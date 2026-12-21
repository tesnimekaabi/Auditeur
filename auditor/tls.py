"""Versions TLS acceptées (F5). Poignées de main normales, sans données envoyées."""
import socket
import ssl
import warnings

ACCEPTED, REFUSED, UNTESTABLE = "acceptée", "refusée par le serveur", "non testable ici"
VERSIONS = {"SSLv3": "SSLv3", "TLS 1.0": "TLSv1", "TLS 1.1": "TLSv1_1",
            "TLS 1.2": "TLSv1_2", "TLS 1.3": "TLSv1_3"}
OBSOLETE = ("SSLv3", "TLS 1.0", "TLS 1.1")
LOCAL_ERRORS = ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE")


def make_context(label):
    """Contexte limité à une seule version. Lève une erreur si indisponible."""
    attribute = VERSIONS[label]
    if not getattr(ssl, "HAS_" + attribute, False):
        raise ValueError("version absente du client")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Sonde uniquement : le certificat est vérifié séparément.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = context.maximum_version = getattr(ssl.TLSVersion, attribute)
    if label in OBSOLETE:
        context.set_ciphers("ALL:@SECLEVEL=0")
    return context


def client_can_offer(label):
    """Vérifie en mémoire que le client local sait produire un ClientHello."""
    try:
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = make_context(label).wrap_bio(incoming, outgoing, server_hostname="localhost")
        obj.do_handshake()
    except ssl.SSLWantReadError:
        return True
    except (ssl.SSLError, ValueError):
        return False
    return True


def probe_version(host, port, label, timeout):
    """Retourne (statut, infos de connexion ou None)."""
    if not client_can_offer(label):
        return UNTESTABLE, None
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            try:
                with make_context(label).wrap_socket(raw, server_hostname=host) as tls:
                    return ACCEPTED, {"der": tls.getpeercert(binary_form=True),
                                      "cipher": tls.cipher()[0]}
            except ssl.SSLError as error:
                local = error.reason in LOCAL_ERRORS
                return (UNTESTABLE if local else REFUSED), None
            except (ConnectionResetError, BrokenPipeError):
                return REFUSED, None
    except OSError:  # réseau, port fermé, timeout : non concluant
        return UNTESTABLE, None


def probe_all(host, port, timeout):
    """Teste toutes les versions et retient la meilleure connexion réussie."""
    statuses, best, best_label = {}, None, None
    for label in VERSIONS:
        statuses[label], info = probe_version(host, port, label, timeout)
        if statuses[label] == UNTESTABLE and client_can_offer(label):  # second essai réseau
            statuses[label], info = probe_version(host, port, label, timeout)
        if info:
            best, best_label = info, label
    return statuses, best, best_label


def environment():
    """Informations pour la section « Limites de la vérification »."""
    import platform
    return {"python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION,
            "testables": [v for v in VERSIONS if client_can_offer(v)]}
