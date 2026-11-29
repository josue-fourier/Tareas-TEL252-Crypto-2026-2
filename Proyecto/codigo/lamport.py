"""Firma de un solo uso de Lamport y ataque por reutilización de clave (proyecto TEL252).

Reutiliza la función hash H (SHA-256) de merkle_wots.py sin duplicar primitivas.
Uso: from lamport import Lamport, ataque_reutilizacion_lamport
"""
import os
import sys
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from merkle_wots import H


class Lamport:
    """Esquema de firma de un solo uso de Lamport sobre SHA-256 (256 bits)."""

    NUM_BITS = 256
    HASH_BYTES = 32
    SK_SIZE = 2 * NUM_BITS * HASH_BYTES  # 16 384 B (512 secretos de 32 B)
    PK_SIZE = 2 * NUM_BITS * HASH_BYTES  # 16 384 B (512 hashes de 32 B)
    SIG_SIZE = NUM_BITS * HASH_BYTES     #  8 192 B (256 secretos revelados)

    @staticmethod
    def _hash_to_bits(msg_hash: bytes) -> list[int]:
        """Extrae los 256 bits de un resumen SHA-256 en orden big-endian."""
        val = int.from_bytes(msg_hash, 'big')
        return [(val >> (255 - i)) & 1 for i in range(256)]

    def keygen(self) -> tuple[bytes, bytes]:
        """Genera (SK, PK) de 16 384 bytes cada una.

        Para cada bit i in {0..255} y valor b in {0, 1}, el bloque (2*i + b)
        de 32 bytes almacena sk_{i,b} en SK y H(sk_{i,b}) en PK.
        """
        sk_blocks = [os.urandom(self.HASH_BYTES) for _ in range(2 * self.NUM_BITS)]
        pk_blocks = [H(sk_ib) for sk_ib in sk_blocks]
        return b''.join(sk_blocks), b''.join(pk_blocks)

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        """Firma msg revelando sk_{i, b_i} para cada bit b_i de H(msg) (8 192 B)."""
        if len(sk) != self.SK_SIZE:
            raise ValueError(f"Tamaño de clave privada inválido: {len(sk)} B (esperado {self.SK_SIZE} B).")
        bits = self._hash_to_bits(H(msg))
        sig_blocks = [
            sk[(2 * i + bits[i]) * self.HASH_BYTES : (2 * i + bits[i] + 1) * self.HASH_BYTES]
            for i in range(self.NUM_BITS)
        ]
        return b''.join(sig_blocks)

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        """Verifica que H(sig_i) == pk_{i, b_i} para los 256 bits de H(msg)."""
        if len(pk) != self.PK_SIZE or len(sig) != self.SIG_SIZE:
            return False
        bits = self._hash_to_bits(H(msg))
        for i in range(self.NUM_BITS):
            sig_i = sig[i * self.HASH_BYTES : (i + 1) * self.HASH_BYTES]
            pk_offset = (2 * i + bits[i]) * self.HASH_BYTES
            pk_ib = pk[pk_offset : pk_offset + self.HASH_BYTES]
            if H(sig_i) != pk_ib:
                return False
        return True


def ataque_reutilizacion_lamport(
    pk: bytes,
    firmas_observadas: list[tuple[bytes, bytes]],
    prefijo: str = "Transferir $1000 a Mallory #",
    max_intentos: int = 1_000_000,
) -> dict:
    """Falsifica una firma Lamport a partir de k firmas hechas con la misma clave.

    El atacante solo recibe la clave pública `pk` y pares `(mensaje, firma)` legítimos,
    sin acceso a la clave privada `sk`.
    """
    if not firmas_observadas:
        raise ValueError("Se requiere al menos una firma observada para el ataque.")
    if len(pk) != Lamport.PK_SIZE:
        raise ValueError("Clave pública Lamport inválida.")

    esquema = Lamport()
    secretos: list[list[bytes | None]] = [[None, None] for _ in range(Lamport.NUM_BITS)]
    mensajes_legitimos = {m for m, _ in firmas_observadas}
    historial_bits_fijos: list[int] = []

    for msg, sig in firmas_observadas:
        if not esquema.verify(pk, msg, sig):
            raise ValueError("Una de las firmas observadas no es válida bajo pk.")
        bits = esquema._hash_to_bits(H(msg))
        for i, b in enumerate(bits):
            secretos[i][b] = sig[i * 32 : (i + 1) * 32]
        fijos_actuales = sum(
            1 for par in secretos if (par[0] is None) or (par[1] is None)
        )
        historial_bits_fijos.append(fijos_actuales)

    # Máscara de posiciones donde el atacante solo conoce uno de los dos secretos
    mask_fijos = 0
    valor_fijos = 0
    num_bits_fijos = 0
    for i in range(Lamport.NUM_BITS):
        s0, s1 = secretos[i]
        if s0 is None or s1 is None:
            num_bits_fijos += 1
            bit_pos = 255 - i
            mask_fijos |= (1 << bit_pos)
            if s1 is not None:
                valor_fijos |= (1 << bit_pos)

    k = len(firmas_observadas)
    bits_fijos_esperados = Lamport.NUM_BITS / (2 ** (k - 1))

    for intentos in range(1, max_intentos + 1):
        candidato = f"{prefijo}{intentos}".encode('utf-8')
        if candidato in mensajes_legitimos:
            continue
        resumen_int = int.from_bytes(H(candidato), 'big')
        if (resumen_int & mask_fijos) == valor_fijos:
            bits_candidato = [(resumen_int >> (255 - i)) & 1 for i in range(Lamport.NUM_BITS)]
            firma_falsa = b''.join(
                secretos[i][bits_candidato[i]] for i in range(Lamport.NUM_BITS)  # type: ignore[misc]
            )
            secretos_conocidos = sum(
                (par[0] is not None) + (par[1] is not None) for par in secretos
            )
            return {
                'k': k,
                'mensaje_falso': candidato,
                'firma_falsa': firma_falsa,
                'bits_fijos': num_bits_fijos,
                'bits_fijos_esperados': bits_fijos_esperados,
                'intentos': intentos,
                'intentos_esperados_dado_fijos': 1 << num_bits_fijos,
                'intentos_esperados_teoricos': 2 ** round(bits_fijos_esperados),
                'secretos_revelados': secretos_conocidos,
                'historial_bits_fijos': historial_bits_fijos,
            }

    raise RuntimeError(
        f"No se encontró mensaje falsificable tras {max_intentos} intentos "
        f"({num_bits_fijos} bits fijos)."
    )
