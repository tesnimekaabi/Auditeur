# Auditeur de configuration de sécurité des sites web

## Installation (terminal PyCharm)
    pip install -r requirements.txt

## Utilisation
    python main.py --url example.com
    python main.py --file sites.txt --format all --output rapport
    python main.py --url example.com --format json --output nouveau --compare rapport.json
    python -m pytest

## Organisation
- main.py : ligne de commande et audit parallèle
- auditor/headers.py, cookies.py, certificate.py, tls.py, fetch.py : contrôles
- auditor/scoring.py : note et lettre ; report.py : rapports
- scoring.json : barème modifiable

## Choix d'interprétation
- « www.site » et « site » sont considérés comme le même domaine.
- Versions obsolètes acceptées : -3 points si TLS 1.2/1.3 est aussi disponible, -6 sinon.
- Une non-correspondance de nom ou une chaîne non reconnue rend le certificat invalide (plafond E).
- Si la vérification du certificat échoue, les en-têtes sont relus sans vérification (signalé).
- Port 80 inaccessible : 0 point de redirection.
- Les cookies de session sont reconnus par leur nom.

Utiliser uniquement sur vos sites ou des sites de test autorisés.
# Auditeur
# Projet_Audit_S-curit-_Web
