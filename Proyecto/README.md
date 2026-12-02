# Proyecto TEL252: firmas digitales basadas en hash

Equipo **Hashquantum (grupo 7)**. Pendientes, roles y cómo compilar: [TODO.md](TODO.md).

```
Proyecto/
├── informe-tel252/          Informe LaTeX (informe-firmas-hash-grupo7.tex, referencias.bib)
│   └── figuras/             PDF de las figuras (los genera codigo/bench.ipynb)
├── presentacion/            Beamer de la presentación (toma las figuras de ../informe-tel252/figuras)
└── codigo/
    ├── merkle_wots.py       H (SHA-256), chain, WOTS y MerkleTree: importar desde aquí, no copiar
    ├── lamport.py           Lamport y el ataque por reutilización de clave (ataque_reutilizacion_lamport)
    ├── test_esquemas.py     Pruebas: Lamport, WOTS (w=4, 16, 256), ataque k=6 y Merkle
    ├── demo.py              Demostración en terminal (3 partes de la PoC)
    ├── demo_web.py          Demostración web para el video (abre demo_ui.html en el navegador)
    ├── bench.ipynb          Benchmark vs ECDSA P-256, PoC de Merkle y gráficos
    ├── resultados.json      Medias y desviaciones del benchmark (N=10000)
    ├── bench_ots.py         Tiempos de Lamport y WOTS (agrega sus claves a resultados.json)
    ├── ataque_bench.py      Ataque a Lamport: corrida de la demo + 1000 ensayos con claves y mensajes distintos
    ├── ataque_resultados.json  Resultado de ataque_bench.py (bits fijos, intentos, firmas aceptadas)
    └── figuras_presentacion.py Figuras extra de la presentación (ataque y FIPS 205) en ../informe-tel252/figuras
```

## Ejecutar (desde `codigo/`)

| Qué | Comando | Tiempo |
|---|---|---|
| Pruebas | `python -m unittest test_esquemas` | < 1 s (10 pruebas) |
| Demo en terminal | `python demo.py` (con `--pausa` para narrar) | segundos |
| Demo web del video | `python demo_web.py` (abre el navegador en 127.0.0.1) | segundos |
| Tiempos de Lamport y WOTS | `python bench_ots.py` | ~1 min |
| Ataque a Lamport, estadística | `python ataque_bench.py --ensayos 1000 --k 6` | ~4 s |
| Benchmark y gráficos | ejecutar `bench.ipynb` | ~8 min con N=10000 |

Solo usan la biblioteca estándar (`hashlib`), salvo ECDSA en `bench.ipynb` (`cryptography`).

## Resultados clave

- Lamport: firma de 8 192 B (128 veces ECDSA) y verificación en 0,126 ms (2,0 veces); WOTS `w=16`: 2 144 B y 0,154 ms.
- Merkle `h=4`, `w=16`: firma de 2 308 B (36,1 veces ECDSA P-256) y verificación en 0,163 ms (2,5 veces ECDSA).
- Frente a FIPS 205: SLH-DSA-128s firma 7 856 B (categoría 1) y SLH-DSA-256s, con el mismo `n=32` que nuestro SHA-256, firma 29 792 B, ambos sin estado y hasta 2^64 firmas.
- Ataque a Lamport con `k=6` firmas de la misma clave: firma falsificada aceptada en 1000 de 1000 ensayos; 7,9 bits fijos en promedio (esperado 8) y mediana de 117 intentos.

## Compilar

- Informe: `latexmk -pdf informe-firmas-hash-grupo7.tex` en `informe-tel252/`; presentación: `latexmk -pdf presentacion-firmas-hash-grupo7.tex` en `presentacion/`. Los PDF compilados están en `.gitignore`.
- Código nuevo: agregar módulos en `codigo/` y reutilizar `H` de `merkle_wots.py`.
