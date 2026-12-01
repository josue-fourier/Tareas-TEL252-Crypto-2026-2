"""Figuras extra de la presentación: ataque a Lamport y tamaño de firma frente a FIPS 205.

Uso: python figuras_presentacion.py [--ensayos 1000] [--k 6]
  -> ../informe-tel252/figuras/{ataque_lamport.pdf, firmas_fips205.pdf}
"""
import argparse
import os
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ataque_bench import ensayo  # noqa: E402
from lamport import Lamport  # noqa: E402

plt.rcParams.update({
    "font.size": 10, "font.family": "sans-serif", "axes.labelsize": 10,
    "xtick.labelsize": 9, "ytick.labelsize": 9, "legend.fontsize": 8.5,
    "axes.spines.top": False, "axes.spines.right": False,
    "savefig.bbox": "tight", "savefig.pad_inches": 0.02,
})
FIG = Path(__file__).resolve().parent.parent / "informe-tel252" / "figuras"
C_AZUL, C_ROJO, C_GRIS, C_OK = "#4C72B0", "#C44E52", "#7f7f7f", "#55A868"
miles = lambda v: f"{v:,.0f}".replace(",", " ")  # 29 792 (espacio de miles)


def fig_ataque(ensayos: int, k: int) -> None:
    lamport = Lamport()
    res = [ensayo(lamport, [f"Pago autorizado #{t}-{i}".encode() for i in range(1, k + 1)])
           for t in range(ensayos)]
    assert all(r["aceptada"] for r in res)
    fijos = [r["bits_fijos"] for r in res]
    intentos = [r["intentos"] for r in res]

    fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.2, 2.7))
    lo, hi = min(fijos), max(fijos)
    a1.hist(fijos, bins=range(lo, hi + 2), color=C_AZUL, align="left", rwidth=0.85)
    esperado = 256 / 2 ** (k - 1)
    a1.axvline(esperado, color=C_ROJO, ls="--", lw=1.2, label=f"Esperado: {esperado:g}")
    a1.set(xlabel="Bits que el atacante no controla", ylabel="Ensayos")
    a1.legend(frameon=False)

    srt = sorted(intentos)
    a2.plot(srt, [(i + 1) / len(srt) for i in range(len(srt))], color=C_AZUL, lw=1.8)
    a2.set_xscale("log")
    med = srt[len(srt) // 2]
    a2.axvline(med, color=C_ROJO, ls="--", lw=1.2, label=f"Mediana: {med}")
    a2.set(xlabel="Intentos hasta falsificar (log)", ylabel="Fracción acumulada")
    a2.legend(frameon=False, loc="lower right")
    fig.suptitle(f"k={k} firmas con la misma clave: {ensayos} de {ensayos} falsificaciones aceptadas",
                 fontsize=10)
    fig.savefig(FIG / "ataque_lamport.pdf")
    print("ataque: media bits", sum(fijos) / len(fijos), "mediana intentos", med)


def fig_fips205() -> None:
    # Tamaños de firma en bytes: medido (ECDSA r||s, Merkle h=4) y FIPS 205, tabla 2.
    datos = [("ECDSA P-256", 64, C_GRIS), ("Merkle h=4\nw=16 (nuestro)", 2308, C_AZUL),
             ("Lamport\n(nuestro)", 8192, "#8FA9D6"),
             ("SLH-DSA\n128s", 7856, C_OK), ("SLH-DSA\n128f", 17088, C_OK),
             ("SLH-DSA\n256s", 29792, C_OK)]
    fig, ax = plt.subplots(figsize=(7.0, 2.9))
    ax.bar(range(len(datos)), [d[1] for d in datos], color=[d[2] for d in datos], width=0.6)
    ax.set_yscale("log")
    for i, (_, v, _) in enumerate(datos):
        ax.text(i, v * 1.15, f"{miles(v)} B", ha="center", fontsize=9, fontweight="bold")
    ax.set_xticks(range(len(datos)), [d[0] for d in datos])
    ax.set_ylabel("Firma (bytes, log)")
    ax.set_ylim(30, 9e4)
    fig.savefig(FIG / "firmas_fips205.pdf")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ensayos", type=int, default=1000)
    ap.add_argument("--k", type=int, default=6)
    a = ap.parse_args()
    os.makedirs(FIG, exist_ok=True)
    fig_ataque(a.ensayos, a.k)
    fig_fips205()
