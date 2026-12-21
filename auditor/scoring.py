"""Calcul de la note et de la lettre (F7, section 4)."""
GRADE_ORDER = "ABCDEF"


def letter(score, config):
    """Lettre correspondant à une note."""
    for grade in "ABCDE":
        if score >= config["grades"][grade]:
            return grade
    return "F"


def compute(findings, config, has_https=True, has_cookies=True, invalid_cert=False):
    """Retourne (note, lettre, détail par catégorie, normalisée, raison du plafond)."""
    categories, obtained, applicable, normalized = {}, 0.0, 0.0, False
    for name, weight in config["weights"].items():
        if name == "cookies" and not has_cookies and name in config["not_applicable"]:
            categories[name] = None
            normalized = True
            continue
        lost = sum(f.lost for f in findings if f.category == name)
        if name == "cookies":
            maximum = weight
        else:
            table = config[name]
            maximum = max(table.values()) if name == "redirect" else sum(table.values())
        points = weight * max(0.0, maximum - lost) / maximum if maximum else 0.0
        if name in ("cert_tls", "redirect") and not has_https:
            points = 0.0
        categories[name] = [round(points, 1), weight]
        obtained += points
        applicable += weight
    score = int(obtained / applicable * 100 + 0.5 + 1e-9) if applicable else 0
    grade, reason = letter(score, config), ""
    for active, key, text in ((invalid_cert, "invalid_cert", "certificat invalide"),
                              (not has_https, "no_https", "absence de HTTPS")):
        if active:
            cap = config["caps"][key]
            if GRADE_ORDER.index(grade) < GRADE_ORDER.index(cap):
                grade, reason = cap, f"Lettre plafonnée à {cap} : {text}"
    return score, grade, categories, normalized, reason
