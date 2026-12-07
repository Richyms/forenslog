import argparse
import sys
from pathlib import Path

from forenslog.integrity import compute_hash
from forenslog.parser.apache  import ApacheParser
from forenslog.parser.nginx   import NginxParser
from forenslog.parser.django  import DjangoParser
from forenslog.parser.fastapi import FastAPIParser
from forenslog.export import write_report

PARSERS = [
    ("Apache",   ApacheParser()),
    ("Nginx",    NginxParser()),
    ("Django",   DjangoParser()),
    ("FastAPI",  FastAPIParser()),
]

SAMPLE_LINES = 10  # líneas usadas para detectar formato


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="forenslog",
        description="Normalización de logs de servidor web con verificación de integridad forense.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("analyze", help="Analiza un archivo de log")
    analyze.add_argument("--input",  "-i", required=True, metavar="ARCHIVO")
    analyze.add_argument("--output", "-o", required=True, metavar="DIRECTORIO")
    return p


def detect_format(input_path: Path):
    """Lee las primeras SAMPLE_LINES líneas y retorna (nombre, parser) o None."""
    with open(input_path, "r", encoding="utf-8", errors="replace") as f:
        sample = [next(f, "") for _ in range(SAMPLE_LINES)]

    for name, parser in PARSERS:
        if parser.matches(sample):
            return name, parser
    return None, None


def cmd_analyze(args: argparse.Namespace) -> int:
    input_path  = Path(args.input)
    output_path = Path(args.output)

    # ── CU-01: verificar existencia y permisos ──────────────────────────
    if not input_path.exists():
        print(f"[ERROR] Archivo no encontrado: {input_path}", file=sys.stderr)
        return 1
    if not input_path.is_file():
        print(f"[ERROR] La ruta no corresponde a un archivo: {input_path}", file=sys.stderr)
        return 1
    try:
        input_path.open("rb").close()
    except PermissionError:
        print(f"[ERROR] Sin permisos de lectura: {input_path}", file=sys.stderr)
        return 1

    # ── CU-01: sellado pre-análisis ─────────────────────────────────────
    print("[1/3] Calculando hash pre-análisis...")
    hash_pre = compute_hash(input_path)
    print(f"      SHA-256: {hash_pre}")

    # ── CU-02: detección de formato y normalización ─────────────────────
    print("[2/3] Detectando formato y normalizando...")
    format_name, parser = detect_format(input_path)
    if parser is None:
        print("[ERROR] Formato de log no reconocido.", file=sys.stderr)
        return 1
    print(f"      Formato detectado: {format_name}")

    entries = []
    warnings = 0
    with open(input_path, "r", encoding="utf-8", errors="replace") as f:
        for line_number, line in enumerate(f, start=1):
            if not line.strip():
                continue
            entry = parser.parse_line(line, line_number)
            entries.append(entry)
            if entry.parse_warning:
                warnings += 1

    print(f"      Líneas procesadas: {len(entries)}  |  Advertencias: {warnings}")

    # ── CU-03: verificación de integridad y exportación ─────────────────
    print("[3/3] Verificando integridad y exportando...")
    hash_post = compute_hash(input_path)
    print(f"      SHA-256 post: {hash_post}")

    if hash_pre == hash_post:
        print("      Integridad verificada: OK")
    else:
        print("      [ADVERTENCIA] El archivo fue modificado durante el análisis.", file=sys.stderr)
        for entry in entries:
            entry.integrity_warning = True

    out_file = write_report(output_path, input_path, hash_pre, hash_post, entries, format_name)
    print(f"      Reporte generado: {out_file}")

    return 0


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "analyze":
        sys.exit(cmd_analyze(args))


if __name__ == "__main__":
    main()