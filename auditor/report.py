"""Rapports console, JSON, CSV et HTML (F9) et comparaison (F11)."""
import csv
import json
from dataclasses import asdict
from html import escape

NAMES = {"headers": "En-têtes", "cert_tls": "Certificat/TLS",
         "cookies": "Cookies", "redirect": "Redirection"}
RECALL = ("TLS 1.2 et TLS 1.3 restent toujours vérifiables. « Non testable ici » ne signifie pas "
          "que le serveur refuse la version et ne change pas la note.")


def ranked(results):
    """Sites évalués, du meilleur au moins bon (lettre puis note)."""
    return sorted((r for r in results if r.evaluated), key=lambda r: (r.grade, -r.score))


def category_text(name, value):
    if value is None:
        return f"{NAMES[name]} : N/A (aucun cookie reçu)"
    return f"{NAMES[name]} : {value[0]}/{value[1]}"


def limits(env):
    return [f"Python {env['python']} - {env['openssl']}",
            "Versions testables sur ce poste : " + ", ".join(env["testables"]), RECALL]


def site_lines(r):
    if not r.evaluated:
        return [f"Non évalué : {r.error}"]
    lines = [f"Note : {r.score}/100 - {r.grade}" + (" (normalisée)" if r.normalized else "")]
    if r.cap_reason:
        lines.append(r.cap_reason)
    lines += [category_text(n, v) for n, v in r.categories.items()]
    if r.certificate:
        c = r.certificate
        lines.append(f"Certificat : émetteur {c['emetteur']} ; expire le {c['expire_le']} ; "
                     f"{c['cle']} ; {c['signature']} ; suite {r.cipher}")
    lines.append("TLS : " + ", ".join(f"{k} {v}" for k, v in r.tls_versions.items()))
    lines += r.notes
    return lines


def finding_text(f):
    return (f"[{f.severity}] {f.control} (-{f.lost:.1f} pts avant pondération) : "
            f"{f.message} -> {f.recommendation}")


def console(results, env, stamp):
    out = [f"Audit du {stamp}", "", "CLASSEMENT"]
    for i, r in enumerate(ranked(results), 1):
        out.append(f"{i:2}. {r.grade} {r.score:3}/100 {'*' if r.normalized else ' '} {r.target}")
    out.append("(* note normalisée, sans cookies)")
    for r in results:
        out += ["", f"=== {r.target} ==="] + site_lines(r)
        out += ["  " + finding_text(f) for f in r.findings]
    out += ["", "LIMITES DE LA VÉRIFICATION"] + limits(env)
    return "\n".join(out)


def write_json(path, results, env, stamp):
    data = {"date": stamp, "limites": env, "sites": [asdict(r) for r in results]}
    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, indent=2)


def safe_cell(value):
    """Protège contre l'injection de formules dans un tableur."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@")) else text


def write_csv(path, results, env, stamp):
    with open(path, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file, delimiter=";")
        writer.writerow(["date", "site", "note", "lettre", "normalisée", "contrôle",
                         "gravité", "points perdus", "constat", "recommandation"])
        for r in results:
            head = [stamp, r.target, r.score, r.grade, r.normalized]
            rows = [[f.control, f.severity, round(f.lost, 1), f.message, f.recommendation]
                    for f in r.findings] or [["", "", "", r.error, ""]]
            for row in rows:
                writer.writerow([safe_cell(v) for v in head + row])
        for line in limits(env):
            writer.writerow(["LIMITES", safe_cell(line)])


def write_html(path, results, env, stamp):
    def items(lines):
        return "<ul>" + "".join(f"<li>{escape(x)}</li>" for x in lines) + "</ul>"

    rows = "".join(
        f"<tr><td>{i}</td><td>{escape(r.target)}</td><td>{r.score}"
        f"{' (normalisée)' if r.normalized else ''}</td><td class='{r.grade}'>{r.grade}</td></tr>"
        for i, r in enumerate(ranked(results), 1))
    details = "".join(
        f"<h2>{escape(r.target)}</h2>{items(site_lines(r))}"
        f"{items([finding_text(f) for f in r.findings])}" for r in results)
    page = f"""<!doctype html><html lang="fr"><meta charset="utf-8"><title>Rapport d'audit</title>
<style>body{{font:15px sans-serif;max-width:900px;margin:auto;padding:20px}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:6px}}
.A,.B{{background:#c8e6c9}}.C,.D{{background:#ffe0b2}}.E,.F{{background:#ffcdd2}}</style>
<h1>Audit de configuration de sécurité</h1><p>{escape(stamp)}</p>
<table><tr><th>Rang</th><th>Site</th><th>Note</th><th>Lettre</th></tr>{rows}</table>
{details}<h2>Limites de la vérification</h2>{items(limits(env))}</html>"""
    with open(path, "w", encoding="utf-8") as file:
        file.write(page)


def compare(previous_path, results):
    """Évolution des notes par rapport à un ancien rapport JSON."""
    with open(previous_path, encoding="utf-8") as file:
        old = {s["target"]: s for s in json.load(file)["sites"]}
    lines = ["ÉVOLUTION"]
    for r in results:
        before = old.get(r.target, {}).get("score")
        if before is None or r.score is None:
            lines.append(f"{r.target} : pas de comparaison possible")
        else:
            lines.append(f"{r.target} : {before} -> {r.score} ({r.score - before:+d})")
    return "\n".join(lines)
