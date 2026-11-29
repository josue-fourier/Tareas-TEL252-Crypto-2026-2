"""Pruebas de verificación para Lamport, WOTS (w=4, 16, 256), ataque k=6 y Merkle (TEL252).

Valida el código nuevo de P1 acoplado sin modificaciones a `merkle_wots.py`.
Ejecución:
  python test_esquemas.py
"""
import os
import statistics
import sys
import unittest
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from lamport import Lamport, ataque_reutilizacion_lamport
from merkle_wots import H, MerkleTree, WOTS


class TestLamport(unittest.TestCase):
    """Tamaños y las 3 pruebas obligatorias para Lamport."""

    def setUp(self) -> None:
        self.lamport = Lamport()
        self.msg = b"Mensaje de prueba TEL252 - Lamport"
        self.msg_alterado = b"Mensaje de prueba TEL252 - Lamport (modificado)"

    def test_tamanos_claves_y_firma(self) -> None:
        sk, pk = self.lamport.keygen()
        sig = self.lamport.sign(sk, self.msg)
        self.assertEqual(len(sk), 16_384)
        self.assertEqual(len(pk), 16_384)
        self.assertEqual(len(sig), 8_192)

    def test_1_firma_valida_verifica(self) -> None:
        sk, pk = self.lamport.keygen()
        for m in (b"", self.msg, "Transacción con tildes áéíóú ñ".encode('utf-8'), os.urandom(1024)):
            sig = self.lamport.sign(sk, m)
            self.assertTrue(self.lamport.verify(pk, m, sig))

    def test_2_mensaje_alterado_rechaza(self) -> None:
        sk, pk = self.lamport.keygen()
        sig = self.lamport.sign(sk, self.msg)
        self.assertFalse(self.lamport.verify(pk, self.msg_alterado, sig))

        # Alterar un solo bit dentro de la firma también debe fallar
        sig_corrupta = bytearray(sig)
        sig_corrupta[0] ^= 0x01
        self.assertFalse(self.lamport.verify(pk, self.msg, bytes(sig_corrupta)))

    def test_3_otra_clave_rechaza(self) -> None:
        sk1, pk1 = self.lamport.keygen()
        sk2, pk2 = self.lamport.keygen()
        sig1 = self.lamport.sign(sk1, self.msg)
        sig2 = self.lamport.sign(sk2, self.msg)
        self.assertFalse(self.lamport.verify(pk1, self.msg, sig2))
        self.assertFalse(self.lamport.verify(pk2, self.msg, sig1))

    def test_formatos_invalidos(self) -> None:
        sk, pk = self.lamport.keygen()
        sig = self.lamport.sign(sk, self.msg)
        self.assertFalse(self.lamport.verify(pk, self.msg, sig[:-1]))
        self.assertFalse(self.lamport.verify(pk[:-32], self.msg, sig))
        with self.assertRaises(ValueError):
            self.lamport.sign(sk[:-32], self.msg)


class TestWOTSExistente(unittest.TestCase):
    """Reutilización y validación de WOTS (merkle_wots.py) para w = 4, 16 y 256."""

    PARAMETROS_ESPERADOS = {
        4: (128, 5, 133, 4_256),
        16: (64, 3, 67, 2_144),
        256: (32, 2, 34, 1_088),
    }

    def test_parametros_y_tres_pruebas_por_w(self) -> None:
        msg = b"Mensaje de prueba TEL252 - WOTS"
        msg_alterado = b"Mensaje de prueba TEL252 - WOTS!"

        for w, (l1_esp, l2_esp, l_esp, sig_esp) in self.PARAMETROS_ESPERADOS.items():
            with self.subTest(w=w):
                wots = WOTS(w=w)
                self.assertEqual((wots.l1, wots.l2, wots.l), (l1_esp, l2_esp, l_esp))

                sk1, pk1 = wots.keygen()
                sk2, pk2 = wots.keygen()
                sig1 = wots.sign(sk1, msg)
                sig2 = wots.sign(sk2, msg)

                self.assertEqual(len(pk1), 32)
                self.assertEqual(len(sig1), sig_esp)

                # 1) Firma válida
                self.assertTrue(wots.verify(pk1, msg, sig1))
                # 2) Mensaje alterado
                self.assertFalse(wots.verify(pk1, msg_alterado, sig1))
                # 3) Otra clave
                self.assertFalse(wots.verify(pk1, msg, sig2))
                self.assertFalse(wots.verify(pk2, msg, sig1))


class TestAtaqueLamport(unittest.TestCase):
    """Verificación del ataque a Lamport con k = 6 firmas reutilizando la clave."""

    def test_ataque_poc_k6_falsifica_y_verifica(self) -> None:
        lamport = Lamport()
        sk, pk = lamport.keygen()
        mensajes = [f"Pago autorizado #{i}".encode('utf-8') for i in range(1, 7)]
        pares = [(m, lamport.sign(sk, m)) for m in mensajes]

        res = ataque_reutilizacion_lamport(
            pk=pk,
            firmas_observadas=pares,
            prefijo="Transferir $1000 a Mallory #",
        )

        self.assertEqual(res['k'], 6)
        self.assertEqual(res['bits_fijos_esperados'], 8.0)
        self.assertEqual(res['bits_fijos'], 7)
        self.assertEqual(res['intentos'], 130)
        self.assertEqual(res['mensaje_falso'], b"Transferir $1000 a Mallory #130")
        self.assertNotIn(res['mensaje_falso'], mensajes)
        self.assertEqual(len(res['firma_falsa']), 8_192)
        self.assertTrue(lamport.verify(pk, res['mensaje_falso'], res['firma_falsa']))

    def test_media_empirica_bits_fijos_cercana_a_8(self) -> None:
        # En 200 experimentos independientes con k=6 mensajes aleatorios,
        # E[bits fijos] = 256 / 2^5 = 8.0
        conteos_fijos = []
        for exp in range(200):
            resumenes = [
                int.from_bytes(H(f"exp-{exp}-msg-{j}".encode('utf-8')), 'big')
                for j in range(6)
            ]
            and_all = resumenes[0]
            or_all = resumenes[0]
            for r in resumenes[1:]:
                and_all &= r
                or_all |= r
            # Un bit i es fijo si todos son 1 (bit en and_all) o todos son 0 (bit 0 en or_all)
            mask_256 = (1 << 256) - 1
            fijos_mask = and_all | ((~or_all) & mask_256)
            conteos_fijos.append(fijos_mask.bit_count())

        media_fijos = statistics.mean(conteos_fijos)
        self.assertGreater(media_fijos, 7.0)
        self.assertLess(media_fijos, 9.0)

    def test_rechaza_firma_observada_invalida(self) -> None:
        lamport = Lamport()
        sk, pk = lamport.keygen()
        sig_mala = bytearray(lamport.sign(sk, b"msg1"))
        sig_mala[10] ^= 0xFF
        with self.assertRaises(ValueError):
            ataque_reutilizacion_lamport(pk, [(b"msg1", bytes(sig_mala))])


class TestIntegracionMerkle(unittest.TestCase):
    """Verifica el acoplamiento con MerkleTree de merkle_wots.py."""

    def test_merkle_16_firmas_y_agotamiento(self) -> None:
        arbol = MerkleTree(h=4, w=16)
        otro = MerkleTree(h=4, w=16)

        firmas = []
        for i in range(16):
            msg = f"Mensaje #{i}".encode('utf-8')
            sig = arbol.sign(msg)
            self.assertEqual(len(sig), 2_308)
            self.assertTrue(MerkleTree.verify(arbol.root, msg, sig, h=4, w=16))
            firmas.append((msg, sig))

        # Mensaje alterado y firma de otro árbol deben rechazarse
        self.assertFalse(MerkleTree.verify(arbol.root, b"Mensaje #0 alterado", firmas[0][1], h=4, w=16))
        sig_otro = otro.sign(b"Mensaje #0")
        self.assertFalse(MerkleTree.verify(arbol.root, b"Mensaje #0", sig_otro, h=4, w=16))

        # Firma #17 debe lanzar ValueError
        with self.assertRaises(ValueError):
            arbol.sign(b"Mensaje #17")


if __name__ == "__main__":
    unittest.main(verbosity=2)
