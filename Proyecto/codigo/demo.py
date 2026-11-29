"""Demostración (PoC) para el video del proyecto TEL252.

Ejecuta las tres partes de la prueba de concepto descritas en el informe,
acoplándose sin cambios a `merkle_wots.py` y `lamport.py`:
  1. Validación de Lamport, WOTS (w = 4, 16, 256) y Merkle (h = 4, w = 16)
     con sus 3 pruebas (firma válida, mensaje alterado y firma con otra clave).
  2. Ataque por reutilización de clave en Lamport con k = 6 firmas.
  3. Estado y agotamiento de claves en el árbol de Merkle (16 firmas + rechazo #17).

Uso:
  python demo.py           # ejecución continua
  python demo.py --pausa   # pausa entre secciones para narrar el video
"""
import argparse
import sys
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from lamport import Lamport, ataque_reutilizacion_lamport
from merkle_wots import MerkleTree, WOTS


def pausar_si_corresponde(interactivo: bool, etiqueta: str) -> None:
    if interactivo:
        input(f"\n[Presiona Enter para continuar a {etiqueta}...] ")


def validar_tres_pruebas_lamport() -> dict:
    lamport = Lamport()
    msg = b"Contrato digital TEL252"
    msg_alterado = b"Contrato digital TEL252 (alterado)"

    sk, pk = lamport.keygen()
    sk_otra, _ = lamport.keygen()

    sig = lamport.sign(sk, msg)
    sig_otra = lamport.sign(sk_otra, msg)

    ok_valida = lamport.verify(pk, msg, sig)
    ok_alterado = not lamport.verify(pk, msg_alterado, sig)
    ok_otra_clave = not lamport.verify(pk, msg, sig_otra)

    assert ok_valida and ok_alterado and ok_otra_clave
    return {
        'sk_size': len(sk),
        'pk_size': len(pk),
        'sig_size': len(sig),
        'ok_valida': ok_valida,
        'ok_alterado': ok_alterado,
        'ok_otra_clave': ok_otra_clave,
    }


def validar_tres_pruebas_wots(w: int) -> dict:
    wots = WOTS(w=w)
    msg = b"Contrato digital TEL252"
    msg_alterado = b"Contrato digital TEL252 (alterado)"

    sk, pk = wots.keygen()
    sk_otra, _ = wots.keygen()

    sig = wots.sign(sk, msg)
    sig_otra = wots.sign(sk_otra, msg)

    ok_valida = wots.verify(pk, msg, sig)
    ok_alterado = not wots.verify(pk, msg_alterado, sig)
    ok_otra_clave = not wots.verify(pk, msg, sig_otra)

    assert ok_valida and ok_alterado and ok_otra_clave
    return {
        'w': w,
        'l1': wots.l1,
        'l2': wots.l2,
        'l': wots.l,
        'pk_comprimida_size': len(pk),
        'pk_cadenas_size': wots.l * 32,
        'sig_size': len(sig),
        'ok_valida': ok_valida,
        'ok_alterado': ok_alterado,
        'ok_otra_clave': ok_otra_clave,
    }


def validar_tres_pruebas_merkle(h: int = 4, w: int = 16) -> dict:
    arbol = MerkleTree(h=h, w=w)
    otro_arbol = MerkleTree(h=h, w=w)

    msg = b"Contrato digital TEL252"
    msg_alterado = b"Contrato digital TEL252 (alterado)"

    sig = arbol.sign(msg)
    sig_otro = otro_arbol.sign(msg)

    ok_valida = MerkleTree.verify(arbol.root, msg, sig, h=h, w=w)
    ok_alterado = not MerkleTree.verify(arbol.root, msg_alterado, sig, h=h, w=w)
    ok_otra_clave = not MerkleTree.verify(arbol.root, msg, sig_otro, h=h, w=w)

    assert ok_valida and ok_alterado and ok_otra_clave
    return {
        'pk_size': len(arbol.root),
        'sig_size': len(sig),
        'ok_valida': ok_valida,
        'ok_alterado': ok_alterado,
        'ok_otra_clave': ok_otra_clave,
    }


def ejecutar_parte_1() -> None:
    print("=" * 72)
    print("PARTE 1: VALIDACIÓN DE ESQUEMAS (FIRMA VÁLIDA, MENSAJE ALTERADO, OTRA CLAVE)")
    print("=" * 72)

    res_l = validar_tres_pruebas_lamport()
    print(
        f"\n[Lamport SHA-256] |PK| = {res_l['pk_size']:,} B | "
        f"|SK| = {res_l['sk_size']:,} B | |Firma| = {res_l['sig_size']:,} B"
    )
    print("  1) Firma válida verifica:            ACEPTADA  [OK]")
    print("  2) Mensaje alterado no verifica:     RECHAZADA [OK]")
    print("  3) Firma de otra clave no verifica:  RECHAZADA [OK]")

    for w in (4, 16, 256):
        res_w = validar_tres_pruebas_wots(w)
        print(
            f"\n[WOTS w={w:<3}] l = {res_w['l1']} + {res_w['l2']} = {res_w['l']} cadenas | "
            f"|PK comp.| = {res_w['pk_comprimida_size']} B ({res_w['pk_cadenas_size']:,} B sin comprimir) | "
            f"|Firma| = {res_w['sig_size']:,} B"
        )
        print("  1) Firma válida verifica:            ACEPTADA  [OK]")
        print("  2) Mensaje alterado no verifica:     RECHAZADA [OK]")
        print("  3) Firma de otra clave no verifica:  RECHAZADA [OK]")

    res_m = validar_tres_pruebas_merkle(h=4, w=16)
    print(
        f"\n[Merkle h=4, w=16] |Raíz (PK)| = {res_m['pk_size']} B | "
        f"|Firma| = {res_m['sig_size']:,} B"
    )
    print("  1) Firma válida verifica:            ACEPTADA  [OK]")
    print("  2) Mensaje alterado no verifica:     RECHAZADA [OK]")
    print("  3) Firma de otro árbol no verifica:  RECHAZADA [OK]")


def ejecutar_parte_2() -> dict:
    print("\n" + "=" * 72)
    print("PARTE 2: ATAQUE POR REUTILIZACIÓN DE CLAVE EN LAMPORT (k = 6 FIRMAS)")
    print("=" * 72)

    lamport = Lamport()
    sk_victima, pk_victima = lamport.keygen()

    mensajes_legitimos = [f"Pago autorizado #{i}".encode('utf-8') for i in range(1, 7)]
    pares_interceptados = [(m, lamport.sign(sk_victima, m)) for m in mensajes_legitimos]

    print(f"\nLa víctima reutiliza una misma clave Lamport en k = {len(pares_interceptados)} mensajes:")
    for m in mensajes_legitimos:
        print(f"  - \"{m.decode('utf-8')}\"")

    resultado = ataque_reutilizacion_lamport(
        pk=pk_victima,
        firmas_observadas=pares_interceptados,
        prefijo="Transferir $1000 a Mallory #",
    )

    print("\nEvolución de bits fijos a medida que el atacante intercepta firmas:")
    print("  Firmas (k) | Bits fijos esperados (256/2^(k-1)) | Bits fijos observados")
    print("  -----------+------------------------------------+----------------------")
    for idx, fijos_obs in enumerate(resultado['historial_bits_fijos'], start=1):
        esp = 256 / (2 ** (idx - 1))
        print(f"      {idx}      |               {esp:6.1f}               |          {fijos_obs:3d}")

    verificada = lamport.verify(
        pk_victima, resultado['mensaje_falso'], resultado['firma_falsa']
    )
    assert verificada

    print("\nResultado de la búsqueda de preimagen parcial por el atacante:")
    print(f"  - Secretos revelados:       {resultado['secretos_revelados']} / 512")
    print(
        f"  - Bits fijos tras k=6:      {resultado['bits_fijos']} observados "
        f"(esperados: {resultado['bits_fijos_esperados']:.0f})"
    )
    print(
        f"  - Intentos hasta falsificar: {resultado['intentos']} observados "
        f"(esperados: ~2^8 = {resultado['intentos_esperados_teoricos']}, "
        f"2^{resultado['bits_fijos']} = {resultado['intentos_esperados_dado_fijos']} dado {resultado['bits_fijos']} bits fijos)"
    )
    print(f"  - Mensaje falsificado:      \"{resultado['mensaje_falso'].decode('utf-8')}\"")
    print(f"  - Tamaño firma falsificada: {len(resultado['firma_falsa']):,} B")
    print(
        "  - ¿Verifica con PK víctima?: "
        + ("SÍ — FALSIFICACIÓN ACEPTADA [OK]" if verificada else "NO [ERROR]")
    )
    return resultado


def ejecutar_parte_3() -> None:
    print("\n" + "=" * 72)
    print("PARTE 3: ESTADO Y LÍMITE DE 2^4 = 16 FIRMAS EN ÁRBOL DE MERKLE (h=4, w=16)")
    print("=" * 72)

    arbol = MerkleTree(h=4, w=16)
    raiz = arbol.root
    print(f"\nÁrbol generado. Raíz (PK global, 32 B): {raiz.hex()[:24]}...")
    print(f"Capacidad máxima: 2^{arbol.h} = {arbol.num_leaves} firmas.\n")

    for i in range(arbol.num_leaves):
        msg = f"Transacción #{i + 1}".encode('utf-8')
        sig = arbol.sign(msg)
        ok = MerkleTree.verify(raiz, msg, sig, h=4, w=16)
        assert ok
        print(f"  [OK] Firma {i + 1:02d}/16 verificada ({len(sig):,} B)")

    print("\nIntentando firmar el mensaje #17 con el índice agotado...")
    try:
        arbol.sign("Transacción #17 - Ilegal".encode('utf-8'))
        raise AssertionError("El árbol permitió firmar más allá de 2^h hojas.")
    except ValueError as exc:
        print(f"  [OK] Firma #17 bloqueada por estado: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Demostración PoC TEL252 (video de 5 min).")
    parser.add_argument(
        "--pausa",
        action="store_true",
        help="Pausa entre las 3 partes para facilitar la grabación del video.",
    )
    args = parser.parse_args()

    ejecutar_parte_1()
    pausar_si_corresponde(args.pausa, "la Parte 2 (Ataque a Lamport)")
    ejecutar_parte_2()
    pausar_si_corresponde(args.pausa, "la Parte 3 (Estado en Merkle)")
    ejecutar_parte_3()

    print("\n" + "=" * 72)
    print("DEMOSTRACIÓN COMPLETADA CON ÉXITO: TODAS LAS PRUEBAS PASARON.")
    print("=" * 72)


if __name__ == "__main__":
    main()
