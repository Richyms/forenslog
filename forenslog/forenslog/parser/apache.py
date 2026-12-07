import re
from datetime import datetime, timezone
from forenslog.parser.base import BaseParser, LogEntry

# Formato Combined Log de Apache/Nginx
_PATTERN = re.compile(
    r'(?P<ip>\S+)'
    r' \S+ \S+ '
    r'\[(?P<time>[^\]]+)\]'
    r' "(?P<request>[^"]+)"'
    r' (?P<status>\d{3})'
    r' (?P<size>\S+)'
)

_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"


def _parse_timestamp(raw: str) -> str:
    try:
        dt = datetime.strptime(raw, _TIME_FMT)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    except Exception:
        return ""


class ApacheParser(BaseParser):

    def matches(self, sample_lines: list[str]) -> bool:
        if not sample_lines:
            return False
        hits = sum(1 for l in sample_lines if _PATTERN.match(l.strip()))
        return hits >= 1

    def parse_line(self, line: str, line_number: int) -> LogEntry:
        raw = line.rstrip("\n")
        m = _PATTERN.match(raw)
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
            source_ip=m.group("ip"),
            method=method,
            path=path,
            protocol=protocol,
            status_code=int(m.group("status")),
            response_size=size,
            raw_line=raw,
        )