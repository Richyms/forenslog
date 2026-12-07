from forenslog.parser.apache import ApacheParser


class NginxParser(ApacheParser):
    """Nginx en su configuración por defecto usa Combined Log Format,
    idéntico al de Apache. Reutilizamos el parser completo."""
    pass