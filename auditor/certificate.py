"""Contrôle du certificat X.509 (F4)."""
import ipaddress
import socket
import ssl
import warnings
from datetime import datetime, timezone

import certifi
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from .models import Finding
from .tls import OBSOLETE, make_context


def chain_error(host, port, label, timeout):
    """Retourne "" (chaîne reconnue), le message d'erreur, ou None si non vérifiable."""
    context = make_context(label)
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_default_certs()
    context.load_verify_locations(cafile=certifi.where())
    if label in OBSOLETE:
        context.set_ciphers("ALL:@SECLEVEL=0")
    for _ in range(2):  # second essai en cas de problème réseau
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    with context.wrap_socket(raw, server_hostname=host):
                        return ""
        except ssl.SSLCertVerificationError as error:
            # 9 et 10 = dates : déjà notées dans le contrôle d'expiration.
            return "" if error.verify_code in (9, 10) else error.verify_message
        except OSError:
            continue
    return None


def name_matches(host, dns_names, ip_names=()):
    """Compare le nom du site aux SAN (joker sur un seul niveau)."""
    host = host.lower().rstrip(".")
    try:
        return ipaddress.ip_address(host) in ip_names
    except ValueError:
        pass
    for name in dns_names:
        name = name.lower().rstrip(".")
        if name == host:
            return True
        if name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]:
            return True
    return False


def inspect(der, host):
    """Extrait les informations utiles du certificat."""
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = san.get_values_for_type(x509.DNSName)
        ips = san.get_values_for_type(x509.IPAddress)
    except x509.ExtensionNotFound:
        dns_names = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
        ips = []
    key = cert.public_key()
    size = getattr(key, "key_size", None)
    with warnings.catch_warnings():  # l'accès à dsa.DSAPublicKey est déprécié
        warnings.simplefilter("ignore")
        classic = (rsa.RSAPublicKey, dsa.DSAPublicKey)
    if isinstance(key, classic):
        key_ok = size >= 2048
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_ok = size >= 256
    else:
        key_ok = isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey))
    try:
        algorithm = cert.signature_hash_algorithm
        signature = algorithm.name if algorithm else "EdDSA"
    except Exception:  # algorithme inconnu de la bibliothèque
        signature = "inconnu"
    now = datetime.now(timezone.utc)
    return {
        "sujet": cert.subject.rfc4514_string(),
        "emetteur": cert.issuer.rfc4514_string(),
        "expire_le": cert.not_valid_after_utc.date().isoformat(),
        "jours_restants": (cert.not_valid_after_utc - now).days,
        "pas_encore_valide": cert.not_valid_before_utc > now,
        "expire": cert.not_valid_after_utc < now,
        "auto_signe": cert.issuer == cert.subject,
        "nom_ok": name_matches(host, dns_names, ips),
        "cle": f"{type(key).__name__.replace('PublicKey', '')} {size or ''}".strip(),
        "cle_ok": key_ok,
        "signature": signature,
        "signature_ok": signature in ("sha256", "sha384", "sha512", "EdDSA")
        or signature.startswith("sha3"),
    }


def check_certificate(info, chain, config):
    """Retourne (constats, raisons d'invalidité)."""
    points = config["cert_tls"]
    findings, invalid = [], []

    def add(control, message, lost, severity, advice):
        findings.append(Finding("cert_tls", control, message, lost, severity, advice))

    if info["expire"] or info["pas_encore_valide"]:
        add("Validité", "Certificat expiré ou pas encore valide.", points["expiry"],
            "haute", "Renouveler le certificat et vérifier l'horloge.")
        invalid.append("certificat expiré ou pas encore valide")
    elif info["jours_restants"] < config["expiry_warning_days"]:
        add("Expiration", f"Expire dans {info['jours_restants']} jours.", points["expiry"] / 2,
            "moyenne", "Renouveler maintenant et automatiser (ACME).")
    if not info["nom_ok"]:
        add("Nom", "Le certificat ne correspond pas au site.", points["name"], "haute",
            "Émettre un certificat dont le SAN contient ce nom.")
        invalid.append("nom non correspondant")
    if info["auto_signe"] or chain:
        reason = "certificat auto-signé" if info["auto_signe"] else chain
        add("Chaîne de confiance", reason, points["chain"], "haute",
            "Utiliser une autorité reconnue et envoyer la chaîne complète.")
        invalid.append(reason)
    if not info["cle_ok"]:
        add("Clé", f"Clé faible : {info['cle']}.", points["crypto"] * 0.6, "haute",
            "Utiliser RSA >= 2048 bits ou ECDSA P-256.")
    if not info["signature_ok"]:
        add("Signature", f"Signature faible : {info['signature']}.", points["crypto"] * 0.4,
            "haute", "Signer avec SHA-256 ou supérieur.")
    return findings, invalid
