from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class LogEntry:
    line_number: int
    timestamp: str          # ISO 8601 UTC  YYYY-MM-DDTHH:MM:SS+00:00
    source_ip: str
    method: str
    path: str
    protocol: str
    status_code: int
    response_size: int
    raw_line: str
    parse_warning: bool = False
    integrity_warning: bool = False


class BaseParser(ABC):

    @abstractmethod
    def matches(self, sample_lines: list[str]) -> bool:
        """Retorna True si las líneas de muestra corresponden a este formato."""

    @abstractmethod
    def parse_line(self, line: str, line_number: int) -> LogEntry:
        """Parsea una línea y retorna un LogEntry.
        Nunca lanza excepción: en caso de error retorna
        LogEntry con parse_warning=True y los campos no
        parseados como cadena vacía / -1."""