import re
from datetime import datetime, timezone
from forenslog.parser.base import BaseParser, LogEntry

# Formato Uvicorn/FastAPI:
# INFO:     127.0.0.1:52000 - "GET /path HTTP/1.1" 200 OK
_PATTERN = re.compile(
    r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?'
    r'\s+-\s+"(?P<request>[^"]+)"'
    r'\s+(?P<status>\d{3})'
)

# Uvicorn no incluye timestamp en el log por defecto,
# se extrae si el handler lo agrega: 2000-10-10 13:55:36,123
_TS_PATTERN = re.compile(
    r'(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
)

_TS_FMT = "%Y-%m-%d %H:%M:%S"


def _parse_timestamp(line: str) -> str:
    m = _TS_PATTERN.search(line)
    if not m:
        return ""
    try:
        dt = datetime.strptime(m.group("ts"), _TS_FMT)
        dt = dt.replace(tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")
    except ValueError:
        return ""


class FastAPIParser(BaseParser):

    def matches(self, sample_lines: list[str]) -> bool:
        if not sample_lines:
            return False
        hits = sum(1 for l in sample_lines if _PATTERN.search(l.strip()))
        return hits >= 1

    def parse_line(self, line: str, line_number: int) -> LogEntry:
        raw = line.rstrip("\n")
        m = _PATTERN.search(raw)
        if not m:
            return LogEntry(
                line_number=line_number,
                timestamp="", source_ip="", method="",
                path="", protocol="", status_code=-1,
                response_size=-1, raw_line=raw,
                parse_warning=True,
            )

        parts = m.group("request").split()
        method   = parts[0] if len(parts) > 0 else ""
        path     = parts[1] if len(parts) > 1 else ""
        protocol = parts[2] if len(parts) > 2 else ""

        return LogEntry(
            line_number=line_number,
            timestamp=_parse_timestamp(raw),
            source_ip=m.group("ip"),
            method=method,
            path=path,
            protocol=protocol,
            status_code=int(m.group("status")),
            response_size=-1,  # Uvicorn no registra tamaño por defecto
            raw_line=raw,
        )