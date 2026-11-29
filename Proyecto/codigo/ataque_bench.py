"""Mide el ataque de reutilización de clave Lamport (k firmas con la misma clave).

1. Corrida de la demo: los mismos 6 mensajes de demo.py ("Pago autorizado #1..6").
2. Repetición: T ensayos con clave y mensajes distintos en cada uno, para ver la
   distribución de bits fijos e intentos frente a lo esperado (256/2^(k-1) bits, 2^bits intentos).

Uso: python ataque_bench.py [--ensayos 1000] [--k 6]   -> escribe ataque_resultados.json
"""
import argparse
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lamport import Lamport, ataque_reutilizacion_lamport  # noqa: E402


def ensayo(lamport: Lamport, mensajes: list[bytes]) -> dict:
    sk, pk = lamport.keygen()
    pares = [(m, lamport.sign(sk, m)) for m in mensajes]
    r = ataque_reutilizacion_lamport(pk=pk, firmas_observadas=pares)
    # la firma falsificada debe verificar con la clave pública de la víctima
    r["aceptada"] = lamport.verify(pk, r["mensaje_falso"], r["firma_falsa"])
    assert r["mensaje_falso"] not in mensajes
    return r


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ensayos", type=int, default=1000)
    ap.add_argument("--k", type=int, default=6)
    a = ap.parse_args()
    lamport = Lamport()

    demo = ensayo(lamport, [f"Pago autorizado #{i}".encode() for i in range(1, a.k + 1)])

    t0 = time.perf_counter()
    res = [ensayo(lamport, [f"Pago autorizado #{t}-{i}".encode() for i in range(1, a.k + 1)])
           for t in range(a.ensayos)]
    dur = time.perf_counter() - t0

    fijos = [r["bits_fijos"] for r in res]
    intentos = [r["intentos"] for r in res]
    salida = {
        "k": a.k,
        "esperado": {"bits_fijos": 256 / 2 ** (a.k - 1), "intentos": 2 ** round(256 / 2 ** (a.k - 1))},
        "demo": {
            "mensaje_falso": demo["mensaje_falso"].decode(),
            "bits_fijos": demo["bits_fijos"],
            "intentos": demo["intentos"],
            "intentos_esperados_dado_fijos": demo["intentos_esperados_dado_fijos"],
            "historial_bits_fijos": demo["historial_bits_fijos"],
            "aceptada": demo["aceptada"],
        },
        "repeticion": {
            "ensayos": a.ensayos,
            "todas_aceptadas": all(r["aceptada"] for r in res),
            "bits_fijos": {"media": statistics.mean(fijos), "desv": statistics.stdev(fijos),
                           "min": min(fijos), "max": max(fijos)},
            "intentos": {"media": statistics.mean(intentos), "mediana": statistics.median(intentos),
                         "min": min(intentos), "max": max(intentos)},
            "segundos_totales": dur,
        },
    }
    out = Path(__file__).resolve().parent / "ataque_resultados.json"
    out.write_text(json.dumps(salida, indent=2, ensure_ascii=False))
    print(json.dumps(salida, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
