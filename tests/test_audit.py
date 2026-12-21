"""Tests unitaires avec réponses simulées (sans réseau)."""
import pytest

from auditor.certificate import check_certificate, name_matches
from auditor.config import load_config
from auditor.cookies import check_cookies
from auditor.fetch import classify_redirect
from auditor.headers import check_headers
from auditor.scoring import compute, letter

CONFIG = load_config()
GOOD = {"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()"}


def test_bons_en_tetes():
    assert check_headers(GOOD, CONFIG) == []


def test_aucun_en_tete():
    assert sum(f.lost for f in check_headers({}, CONFIG)) == 35  # pas de fuite


def test_csp_dangereuse():
    headers = dict(GOOD, **{"Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'"})
    assert sum(f.lost for f in check_headers(headers, CONFIG)) == pytest.approx(10)


def test_sans_cookies_normalise():
    score, grade, categories, normalized, _ = compute([], CONFIG, has_cookies=False)
    assert (score, grade, normalized, categories["cookies"]) == (100, "A", True, None)


def test_cookie_session_compte_double():
    findings = check_cookies(["sessionid=1", "theme=1; Secure; HttpOnly; SameSite=Lax"], CONFIG)
    assert sum(f.lost for f in findings) == pytest.approx(20 * 2 / 3)


@pytest.mark.parametrize("score,grade", [(100, "A"), (90, "A"), (89, "B"), (80, "B"), (79, "C"),
                                         (65, "C"), (64, "D"), (50, "D"), (49, "E"),
                                         (30, "E"), (29, "F")])
def test_seuils(score, grade):
    assert letter(score, CONFIG) == grade


def test_plafond_certificat():
    assert compute([], CONFIG, invalid_cert=True)[1] == "E"


def test_sans_https():
    score, grade, categories, _, _ = compute([], CONFIG, has_https=False)
    assert (score, grade) == (60, "E")
    assert categories["cert_tls"][0] == categories["redirect"][0] == 0


@pytest.mark.parametrize("urls,codes,expected", [
    (["http://a.tn/", "https://a.tn/"], [301, 200], "permanent"),
    (["http://a.tn/", "https://www.a.tn/"], [302, 200], "temporary"),
    (["http://a.tn/", "http://a.tn/x", "https://a.tn/"], [301, 301, 200], "indirect"),
    (["http://a.tn/", "https://b.tn/"], [301, 200], "indirect"),
    (["http://a.tn/"], [200], "none"),
])
def test_redirections(urls, codes, expected):
    assert classify_redirect(urls, codes) == expected


def test_joker_certificat():
    assert name_matches("www.a.tn", ["*.a.tn"])
    assert not name_matches("x.y.a.tn", ["*.a.tn"])


def test_chaine_non_verifiable_sans_penalite():
    info = {"expire": False, "pas_encore_valide": False, "jours_restants": 90,
            "nom_ok": True, "auto_signe": False, "cle_ok": True, "signature_ok": True}
    assert check_certificate(info, None, CONFIG) == ([], [])
