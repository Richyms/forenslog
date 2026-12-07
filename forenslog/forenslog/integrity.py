import hashlib
from pathlib import Path


BLOCK_SIZE = 8192  # 8 KiB


def compute_hash(filepath: Path) -> str:
    """Calcula el hash SHA-256 del contenido binario del archivo.

    Lee en bloques de 8 KiB para mantener consumo de memoria acotado.
    Retorna la huella como cadena hexadecimal en minúsculas.
    """
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(BLOCK_SIZE):
            sha256.update(chunk)
    return sha256.hexdigest()