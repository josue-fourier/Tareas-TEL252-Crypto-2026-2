# TODO del proyecto TEL252

Firmas basadas en hash frente a ECDSA. Presentamos el **mié 2-dic** (segundo día). La retroalimentación cruzada la hacemos ese mismo día, idealmente.

| Rol | Persona | Qué le toca |
|---|---|---|
| P1 | Bastián Reyes | Código base: Lamport, WOTS, ataque y demo |
| P2 | Josué Leiva | Merkle, mediciones y gráficos |
| P3 | Sebastián Moya | Marco teórico y diapositivas |
| P4 | Cristian Pizarro | Informe y coordinación |

Actualizado: 1-dic.

## Lo que falta (en orden)
1. ~~Video de 5 min~~: listo en Google Drive; link en el informe (`\urlvideo`) y en la lámina del video, con QR (1-dic). El `.mov` queda fuera del repo (`.gitignore`).
2. **Ensayo de 15 min (hoy en la noche, si se puede):** intro de 3 a 5 min (láminas 1 a 6), video de 5 min, y resultados, ataque, limitaciones y conclusiones en máximo 7 min (láminas 8 a 12). Cronometrar: con las 2 láminas nuevas, el bloque final puede pasarse.
3. ~~Retroalimentación cruzada~~: dada y recibida con Los LoRabrothers (grupo 5), en el anexo A (1-dic).
4. ~~Revisión entre todos~~: aprobada (1-dic). Redacción pulida y unidades en todos los encabezados de tabla.
5. **Entrega:** `\borradorfalse` aplicado y PDF finales compilados (2-dic). Falta solo subirlos. El informe tiene 11 páginas: cuerpo y referencias en 7 (págs. 3 a 9) y el anexo en las 10 y 11.
6. **Anexo B (2-dic, pedido de la profesora):** justificación de $w=16$ y $h=4$ con RFC 8391, RFC 8554, SP 800-208 y FIPS 205, con referencias propias para no alargar el cuerpo (sigue en págs. 3 a 9). PDF de 13 págs. recompilado; **resubir a Aula antes de hoy 23:59**.

**Revisión de consistencia (1-dic, Claude):** cuadran entre sí los números del informe, las láminas, el README, `resultados.json` y `ataque_resultados.json`, y la demo (7 bits fijos, 130 intentos). Pasan las 10 pruebas. Corregido: «Standards y Technology» en las referencias del NIST, fecha de la portada (diciembre) y cita de W-OTS+ (Hülsing, 2013).

## Ya hecho
- [x] Repartir roles
- [x] Inscribir el equipo y el proyecto, y responder la encuesta
- [x] Crear el repo (`Proyecto/` reúne todo: código, informe y presentación)
- [x] Merkle h=4 con rechazo de índice usado (`codigo/merkle_wots.py`) (P2)
- [x] ECDSA P-256 de referencia (P2)
- [x] Benchmark con N = 10 000 repeticiones (no 100), tablas y 2 gráficos (`codigo/bench.ipynb`, `codigo/resultados.json`) (P2)
- [x] Resultados del informe: Tablas 1 y 2 y Figura 1 (P2)
- [x] Análisis: contraste con la hipótesis (las 4 partes se cumplen), predicción frente a medición y variabilidad (P2)
- [x] PoC de Merkle: 16 firmas, mensaje alterado, firma de otro árbol y firma #17 rechazada (P2)
- [x] Borrador de la presentación Beamer (`presentacion/presentacion-firmas-hash-grupo7.tex`, 15 láminas)
- [x] Pruebas (10) y `demo.py` verificados en el servidor (29-nov)

## Pendiente

### P1: Bastián
- [x] Lamport con sus 3 pruebas (firma válida, mensaje alterado, otra clave) (`codigo/lamport.py`, `codigo/test_esquemas.py`)
- [x] WOTS w = 4, 16 y 256 con sus 3 pruebas. Ya existe en `codigo/merkle_wots.py`: reutilizarlo o validarlo, no duplicarlo (`codigo/test_esquemas.py`, `codigo/demo.py`)
- [x] Ataque a Lamport con k = 6 firmas: bits fijos e intentos observados frente a los esperados (≈ 2^8) (`codigo/lamport.py`)
- [x] `demo.py` para el video (`codigo/demo.py`)
- [x] Informe: párrafo "Prueba de concepto" (Lamport, WOTS y ataque) y la "Firma medida" de Lamport en la Tabla 1 (`informe-tel252/informe-firmas-hash-grupo7.tex`)
- [x] Código nuevo en `codigo/`, importando `H` de `merkle_wots.py` (sirve como `common.py`)

### P3: Seba
- [x] Marco teórico nuevo (Seba, 29-nov). Claude corrigió un `section` duplicado, la fórmula del tamaño de la firma Merkle (la usa la Tabla 1), los $w$ evaluados y el formato de números
- [x] FIPS 205: categoría 1, SLH-DSA-128s/128f (7 856 / 17 088 B) y 2^64 firmas por clave, en el marco teórico
- [ ] Revisar y ajustar el borrador de las diapositivas (`presentacion/presentacion-firmas-hash-grupo7.tex`)

### P4: Cristian
- [ ] Dudas para Berioska: si vale usar una librería para ECDSA y dónde publicar el video. Páginas: decidimos no contar portada ni índice; cuerpo + referencias = 7 páginas exactas (págs. 3-9 del PDF) y el anexo queda en la 10
- [ ] Conseguir un grupo para la retroalimentación cruzada, y el anexo con la retroalimentación dada y recibida → después de presentar
- [ ] Revisar la introducción y la metodología
- [x] Roles USM de los 4 integrantes en la portada del informe. Equipo: **Hashquantum (grupo 7)**
- [ ] Revisión final y PDF de entrega (`\borradorfalse`)
- [x] Páginas: con la cita nueva, cuerpo + referencias siguen en 7 (págs. 3 a 9) y el anexo en la 10 (1-dic)

### P2 y P4
- [x] Análisis: "Limitaciones y contexto" (IR 8547 y 2035; frente a SLH-DSA-128s y 256s; 123 veces ECDSA). Revisarlo entre todos
- [x] Ataque a Lamport repetido 1 000 veces (`codigo/ataque_bench.py`, `codigo/ataque_resultados.json`): resultado en el informe y en la lámina de conclusiones
- [x] Lámina de cierre con QR al repo y QR a la demo web publicada (https://josnic.cl/es/demos/firmas-hash/), 1-dic
- [x] Lamport en todo el estudio (1-dic): tiempos de Lamport y WOTS medidos (`codigo/bench_ots.py`), en la Tabla 2, en resultados, en la conclusión y en la figura de FIPS 205; lámina propia de Lamport; WOTS con ejemplo concreto; metodología, variables, resultados, contraste y ataque más claros; QR al repo; IR 8547 final (oct-2026)
- [x] Láminas nuevas con figuras: ataque a Lamport (distribución de 1 000 ensayos) y limitaciones frente a FIPS 205 (`codigo/figuras_presentacion.py`, 1-dic)
- [ ] Conclusión: borrador listo (29-nov), revisarla entre todos
- [x] Valor esperado teórico del ataque, (1 + 2^(1-k))^256 ≈ 2 640 intentos, en el informe

### Video y presentación
- [ ] Grabar el video de 5 min (P1 o P2)
- [ ] Publicar el video y poner el link en `\urlvideo` (informe) y en la lámina del video (P4)
- [ ] Poner en la lámina del video una miniatura clickeable que apunte a YouTube o al archivo local (P2, cuando exista el video)
- [ ] Ensayo de 15 min: intro de 3 a 5 min, video de 5 min, y conclusiones con preguntas en máximo 7 min (todos)

## Compilar

Todo se compila con `latexmk` (pdflatex más biber). En code-server, LaTeX Workshop lo hace al guardar.

```bash
cd Proyecto/informe-tel252 && latexmk -pdf informe-firmas-hash-grupo7.tex
cd Proyecto/presentacion   && latexmk -pdf presentacion-firmas-hash-grupo7.tex
```

- **Modo borrador:** el informe y la presentación tienen `\borradortrue`. Con eso, cada `\pend{...}` se ve en **rojo** y marca lo que falta. Para entregar, cambien a `\borradorfalse` en los dos `.tex` (informe, línea ~20; presentación, en el preámbulo). Antes de entregar, busquen que no quede ningún `\pend{` con contenido real.
- **Figuras:** `codigo/bench.ipynb` (resultados) y `codigo/figuras_presentacion.py` (ataque y FIPS 205) las generan directo en `informe-tel252/figuras/`, y la presentación las toma de ahí.
- **Archivos generados:** los auxiliares y los PDF compilados están en `.gitignore`. No los suban.
- **Git:** antes de editar, hagan `git pull`. Hagan commits chicos para no pisarse.
