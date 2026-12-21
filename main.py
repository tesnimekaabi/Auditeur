"""Auditeur de configuration de sécurité des sites web."""
import argparse
import logging
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from auditor import report, tls
from auditor.config import load_config
from auditor.engine import audit_site


def positive(kind):
    def convert(text):
        value = kind(text)
        if value <= 0:
            raise argparse.ArgumentTypeError("la valeur doit être positive")
        return value
    return convert


def main():
    parser = argparse.ArgumentParser(description="Audit HTTP/TLS non intrusif.")
    parser.add_argument("--url", nargs="+", default=[], help="une ou plusieurs cibles")
    parser.add_argument("--file", help="fichier texte, une cible par ligne")
    parser.add_argument("--timeout", type=positive(float), default=8.0)
    parser.add_argument("--workers", type=positive(int), default=8)
    parser.add_argument("--format", choices=["console", "json", "csv", "html", "all"],
                        default="console")
    parser.add_argument("--output", default="rapport", help="nom du rapport sans extension")
    parser.add_argument("--config", help="barème JSON personnalisé")
    parser.add_argument("--compare", help="ancien rapport JSON (suivi dans le temps)")
    args = parser.parse_args()

    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    logging.basicConfig(filename="audit.log", level=logging.WARNING, encoding="utf-8",
                        format="%(asctime)s %(levelname)s %(message)s")
    try:
        config = load_config(args.config)
        targets = list(args.url)
        if args.file:
            with open(args.file, encoding="utf-8-sig") as file:
                targets += [x.strip() for x in file if x.strip() and not x.startswith("#")]
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
    targets = list(dict.fromkeys(targets))
    if not targets:
        parser.error("indiquez --url ou --file")

    results = {}
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(audit_site, t, config, args.timeout): t for t in targets}
        for done, future in enumerate(as_completed(futures), 1):
            result = future.result()
            results[futures[future]] = result
            if not result.evaluated:
                logging.warning("%s : %s", result.target, result.error)
            status = f"{result.grade} {result.score}/100" if result.evaluated else "Non évalué"
            print(f"[{done}/{len(targets)}] {result.target} : {status}", file=sys.stderr)

    ordered = [results[t] for t in targets]
    env = tls.environment()
    stamp = datetime.now().astimezone().isoformat(timespec="seconds")
    writers = {"json": report.write_json, "csv": report.write_csv, "html": report.write_html}
    if args.format in ("console", "all"):
        print(report.console(ordered, env, stamp))
    try:
        if args.compare:
            print(report.compare(args.compare, ordered))
        for name, writer in writers.items():
            if args.format in (name, "all"):
                writer(f"{args.output}.{name}", ordered, env, stamp)
                print(f"Rapport écrit : {args.output}.{name}")
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
