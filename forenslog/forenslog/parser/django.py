import re
from datetime import datetime, timezone
from forenslog.parser.base import BaseParser, LogEntry

# Formato Django/Gunicorn:
# [10/Oct/2000 13:55:36] "GET /path HTTP/1.1" 200 2326
# o bien con corchetes de nivel:
# [2000-10-10 13:55:36] "GET /path HTTP/1.1" 200 2326
_PATTERN = re.compile(
    r'\[(?P<time>[^\]]+)\]'
    r'\s+"(?P<request>[^"]+)"'
    r'\s+(?P<status>\d{3})'
    r'\s+(?P<size>\S+)'
)

_FMTS = [
    "%Y-%m-%d %H:%M:%S",
    "%d/%b/%Y %H:%M:%S",
]


def _parse_timestamp(raw: str) -> str:
    for fmt in _FMTS:
        try:
            dt = datetime.strptime(raw.strip(), fmt)
            dt = dt.replace(tzinfo=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")
        except ValueError:
            continue
    return ""


class DjangoParser(BaseParser):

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

        try:
            size = int(m.group("size"))
        except ValueError:
            size = 0

        return LogEntry(
            line_number=line_number,
            timestamp=_parse_timestamp(m.group("time")),
            source_ip="",   # Django no registra IP en el log por defecto
            method=method,
            path=path,
            protocol=protocol,
            status_code=int(m.group("status")),
            response_size=size,
            raw_line=raw,
        )