"""Tiempos de Lamport y WOTS (firmas de un solo uso), con el mismo método que bench.ipynb.

N repeticiones con perf_counter tras 10 de calentamiento; media y desviación estándar en ms.
Agrega las claves "lamport" y "wots" a resultados.json sin tocar ECDSA ni Merkle.

Uso: python bench_ots.py [--n 10000]
"""
import argparse
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lamport import Lamport  # noqa: E402
from merkle_wots import WOTS  # noqa: E402

MSG = b"mensaje_de_prueba_tel252"


def medir(esquema, n: int) -> dict:
    for _ in range(10):  # calentamiento
        sk, pk = esquema.keygen()
        esquema.verify(pk, MSG, esquema.sign(sk, MSG))
    tk, ts, tv = [], [], []
    for _ in range(n):
        t0 = time.perf_counter()
        sk, pk = esquema.keygen()
        t1 = time.perf_counter()
        sig = esquema.sign(sk, MSG)
        t2 = time.perf_counter()
        ok = esquema.verify(pk, MSG, sig)
        t3 = time.perf_counter()
        assert ok
        tk.append((t1 - t0) * 1000); ts.append((t2 - t1) * 1000); tv.append((t3 - t2) * 1000)
    est = lambda t: (statistics.mean(t), statistics.stdev(t))
    return {"keygen": est(tk), "sign": est(ts), "verify": est(tv),
            "sig_size": len(sig), "pk_size": len(pk)}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=10000)
    n = ap.parse_args().n
    ruta = Path(__file__).resolve().parent / "resultados.json"
    res = json.loads(ruta.read_text())
    res["lamport"] = medir(Lamport(), n)
    res["wots"] = {str(w): medir(WOTS(w), n) for w in (4, 16, 256)}
    ruta.write_text(json.dumps(res, indent=2))
    print(json.dumps({k: res[k] for k in ("lamport", "wots")}, indent=1))
