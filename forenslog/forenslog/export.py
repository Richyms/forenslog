import json
from dataclasses import asdict
from pathlib import Path
from forenslog.parser.base import LogEntry


def write_report(
    output_dir: Path,
    input_path: Path,
    hash_pre: str,
    hash_post: str,
    entries: list[LogEntry],
    format_name: str,
) -> Path:
    """Escribe el reporte JSON en output_dir.
    Retorna la ruta del archivo generado."""

    output_dir.mkdir(parents=True, exist_ok=True)
    out_file = output_dir / (input_path.stem + "_forenslog.json")

    integrity_ok = hash_pre == hash_post

    report = {
        "meta": {
            "source_file": str(input_path.resolve()),
            "format_detected": format_name,
            "hash_pre":  hash_pre,
            "hash_post": hash_post,
            "integrity_verified": integrity_ok,
        },
        "entries": [asdict(e) for e in entries],
    }

    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    return out_file