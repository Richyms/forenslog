import hashlib
import json
import tempfile
from pathlib import Path

from forenslog.integrity import compute_hash
from forenslog.parser.apache  import ApacheParser
from forenslog.parser.nginx   import NginxParser
from forenslog.parser.django  import DjangoParser
from forenslog.parser.fastapi import FastAPIParser
from forenslog.export import write_report


# ── Utilidad ────────────────────────────────────────────────────────────────

def _tmp_log(content: str) -> Path:
    """Crea un archivo temporal con el contenido dado y retorna su Path."""
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".log",
                                    delete=False, encoding="utf-8")
    f.write(content)
    f.close()
    return Path(f.name)


# ── IntegrityModule ──────────────────────────────────────────────────────────

def test_hash_known_value():
    """SHA-256 de contenido conocido debe coincidir con valor esperado."""
    p = _tmp_log("hello\n")
    # En Windows el archivo se escribe con CRLF; calcular el expected desde disco.
    expected = hashlib.sha256(p.read_bytes()).hexdigest()
    assert compute_hash(p) == expected

def test_hash_stability():
    """Dos llamadas consecutivas al mismo archivo deben retornar el mismo hash."""
    p = _tmp_log("forenslog test\n")
    assert compute_hash(p) == compute_hash(p)

def test_hash_changes_on_modification():
    """Si el archivo cambia, el hash debe cambiar."""
    p = _tmp_log("original\n")
    h1 = compute_hash(p)
    p.write_text("modificado\n", encoding="utf-8")
    h2 = compute_hash(p)
    assert h1 != h2


# ── ApacheParser ─────────────────────────────────────────────────────────────

APACHE_LINE = '127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326'

def test_apache_matches():
    p = ApacheParser()
    assert p.matches([APACHE_LINE]) is True

def test_apache_parse_fields():
    entry = ApacheParser().parse_line(APACHE_LINE, 1)
    assert entry.source_ip    == "127.0.0.1"
    assert entry.method       == "GET"
    assert entry.path         == "/apache_pb.gif"
    assert entry.protocol     == "HTTP/1.0"
    assert entry.status_code  == 200
    assert entry.response_size == 2326
    assert entry.parse_warning is False

def test_apache_timestamp_utc():
    entry = ApacheParser().parse_line(APACHE_LINE, 1)
    assert entry.timestamp == "2000-10-10T20:55:36+00:00"

def test_apache_bad_line_warning():
    entry = ApacheParser().parse_line("esto no es un log", 5)
    assert entry.parse_warning is True
    assert entry.line_number == 5

def test_apache_size_dash():
    """Tamaño '-' (sin cuerpo) debe parsearse como 0."""
    line = '127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "HEAD / HTTP/1.1" 200 -'
    entry = ApacheParser().parse_line(line, 1)
    assert entry.response_size == 0
    assert entry.parse_warning is False


# ── NginxParser ───────────────────────────────────────────────────────────────

def test_nginx_matches():
    line = '192.168.1.1 - - [10/Oct/2000:13:55:36 -0700] "GET /index HTTP/1.1" 200 512'
    assert NginxParser().matches([line]) is True

def test_nginx_parse():
    line = '192.168.1.1 - - [10/Oct/2000:13:55:36 -0700] "POST /api HTTP/1.1" 201 128'
    entry = NginxParser().parse_line(line, 2)
    assert entry.method == "POST"
    assert entry.status_code == 201


# ── DjangoParser ──────────────────────────────────────────────────────────────

DJANGO_LINE = '[2000-10-10 13:55:36] "GET /admin/ HTTP/1.1" 200 1024'

def test_django_matches():
    assert DjangoParser().matches([DJANGO_LINE]) is True

def test_django_parse_fields():
    entry = DjangoParser().parse_line(DJANGO_LINE, 1)
    assert entry.path        == "/admin/"
    assert entry.status_code == 200
    assert entry.parse_warning is False

def test_django_timestamp_utc():
    entry = DjangoParser().parse_line(DJANGO_LINE, 1)
    assert entry.timestamp == "2000-10-10T13:55:36+00:00"


# ── FastAPIParser ─────────────────────────────────────────────────────────────

FASTAPI_LINE = 'INFO:     127.0.0.1:52000 - "GET /api/v1/items HTTP/1.1" 200 OK'

def test_fastapi_matches():
    assert FastAPIParser().matches([FASTAPI_LINE]) is True

def test_fastapi_parse_fields():
    entry = FastAPIParser().parse_line(FASTAPI_LINE, 1)
    assert entry.source_ip   == "127.0.0.1"
    assert entry.method      == "GET"
    assert entry.path        == "/api/v1/items"
    assert entry.status_code == 200
    assert entry.parse_warning is False


# ── ExportModule ──────────────────────────────────────────────────────────────

def test_export_creates_file():
    p = _tmp_log(APACHE_LINE + "\n")
    entries = [ApacheParser().parse_line(APACHE_LINE, 1)]
    h = compute_hash(p)
    with tempfile.TemporaryDirectory() as d:
        out = write_report(Path(d), p, h, h, entries, "Apache")
        assert out.exists()

def test_export_json_structure():
    p = _tmp_log(APACHE_LINE + "\n")
    entries = [ApacheParser().parse_line(APACHE_LINE, 1)]
    h = compute_hash(p)
    with tempfile.TemporaryDirectory() as d:
        out = write_report(Path(d), p, h, h, entries, "Apache")
        data = json.loads(out.read_text(encoding="utf-8"))
        assert "meta" in data
        assert "entries" in data
        assert data["meta"]["integrity_verified"] is True
        assert data["meta"]["format_detected"] == "Apache"
        assert len(data["entries"]) == 1

def test_export_integrity_flag_false_when_hashes_differ():
    p = _tmp_log(APACHE_LINE + "\n")
    entries = [ApacheParser().parse_line(APACHE_LINE, 1)]
    with tempfile.TemporaryDirectory() as d:
        out = write_report(Path(d), p, "aaa", "bbb", entries, "Apache")
        data = json.loads(out.read_text(encoding="utf-8"))
        assert data["meta"]["integrity_verified"] is False