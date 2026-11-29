# TODO del proyecto TEL252

Firmas basadas en hash frente a ECDSA. La presentación es el **lun 30-nov o el mié 2-dic**; el día lo asigna la profesora. Mientras tanto, preparamos para el lunes.

| Rol | Persona | Qué le toca |
|---|---|---|
| P1 | Bastián Reyes | Código base: Lamport, WOTS, ataque y demo |
| P2 | Josué Leiva | Merkle, mediciones y gráficos |
| P3 | Sebastián Moya | Marco teórico y diapositivas |
| P4 | Cristian Pizarro | Informe y coordinación |

Actualizado: 29-nov.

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
- [x] Borrador de la presentación Beamer (`presentacion/main.tex`, 13 láminas)
- [x] Pruebas (10) y `demo.py` verificados en el servidor (29-nov)

## Pendiente

### P1: Bastián
- [x] Lamport con sus 3 pruebas (firma válida, mensaje alterado, otra clave) (`codigo/lamport.py`, `codigo/test_esquemas.py`)
- [x] WOTS w = 4, 16 y 256 con sus 3 pruebas. Ya existe en `codigo/merkle_wots.py`: reutilizarlo o validarlo, no duplicarlo (`codigo/test_esquemas.py`, `codigo/demo.py`)
- [x] Ataque a Lamport con k = 6 firmas: bits fijos e intentos observados frente a los esperados (≈ 2^8) (`codigo/lamport.py`)
- [x] `demo.py` para el video (`codigo/demo.py`)
- [x] Informe: párrafo "Prueba de concepto" (Lamport, WOTS y ataque) y la "Firma medida" de Lamport en la Tabla 1 (`informe-tel252/main.tex`)
- [x] Código nuevo en `codigo/`, importando `H` de `merkle_wots.py` (sirve como `common.py`)

### P3: Seba
- [ ] Revisar y recortar el marco teórico
- [ ] Confirmar en FIPS 205 los tamaños de firma del nivel de 128 bits (marca en rojo en el informe) → lo cubre Sebastián en el marco teórico
  - Datos ya revisados en FIPS 205, Tabla 2 (pág. 43), para el marco teórico:
    - Nivel de 128 bits = **categoría de seguridad 1** del NIST (n = 16 bytes). FIPS 205 aclara que no da un número de "bits de seguridad": la categoría 1 significa que romperlo cuesta al menos lo mismo que buscar la clave de AES-128.
    - **SLH-DSA-128s:** clave pública de 32 B y firma de **7 856 B**. **SLH-DSA-128f:** clave pública de 32 B y firma de **17 088 B** (la "f" firma más rápido con firmas más grandes). Vale igual para las variantes SHA2 y SHAKE.
    - Garantía EUF-CMA hasta **2^64 firmas por clave** y sin estado. Nuestro Merkle h = 4 firma solo 16 mensajes y con estado.
    - Para contrastar: nuestra firma Merkle w = 16 (2 308 B) es 3,4 veces más chica que la de 128s. Pero usamos SHA-256 completo (n = 32 B), y la variante de SLH-DSA con n = 32 es la 256s (categoría 5): **29 792 B**.
    - Categorías: n = 16 → 1, n = 24 → 3 (192s 16 224 B, 192f 35 664 B), n = 32 → 5 (256s 29 792 B, 256f 49 856 B).
- [ ] Revisar y ajustar el borrador de las diapositivas (`presentacion/main.tex`)

### P4: Cristian
- [ ] Dudas para Berioska: si la portada, las referencias y el anexo cuentan en las 7 páginas (hoy el PDF tiene 9 con portada e índices); si vale usar una librería para ECDSA; dónde publicar el video
- [ ] Conseguir un grupo para la retroalimentación cruzada, y el anexo con la retroalimentación dada y recibida → después de presentar
- [ ] Revisar la introducción y la metodología
- [x] Roles USM de los 4 integrantes en la portada del informe. Equipo: **Hashquantum (grupo 12)**
- [ ] Revisión final y PDF de entrega (`\borradorfalse`)

### P2 y P4
- [ ] Análisis: "Limitaciones y contexto" (migración del NIST, tamaño frente a SLH-DSA)
- [x] Ataque a Lamport repetido 1 000 veces (`codigo/ataque_bench.py`, `codigo/ataque_resultados.json`): resultado en el informe y en la lámina de conclusiones
- [ ] Conclusión: borrador listo (29-nov), revisarla entre todos

### Video y presentación
- [ ] Grabar el video de 5 min (P1 o P2)
- [ ] Publicar el video y poner el link en `\urlvideo` (informe) y en la lámina del video (P4)
- [ ] Poner en la lámina del video una miniatura clickeable que apunte a YouTube o al archivo local (P2, cuando exista el video)
- [ ] Ensayo de 15 min: intro de 3 a 5 min, video de 5 min, y conclusiones con preguntas en máximo 7 min (todos)

## Compilar

Todo se compila con `latexmk` (pdflatex más biber). En code-server, LaTeX Workshop lo hace al guardar.

```bash
cd Proyecto/informe-tel252 && latexmk -pdf main.tex
cd Proyecto/presentacion   && latexmk -pdf main.tex
```

- **Modo borrador:** el informe y la presentación tienen `\borradortrue`. Con eso, cada `\pend{...}` se ve en **rojo** y marca lo que falta. Para entregar, cambien a `\borradorfalse` en los dos `main.tex` (informe, línea ~20; presentación, en el preámbulo). Antes de entregar, busquen que no quede ningún `\pend{` con contenido real.
- **Figuras:** las genera `codigo/bench.ipynb` directo en `informe-tel252/figuras/`, y la presentación las toma de ahí.
- **Archivos generados:** los auxiliares y los `main.pdf` están en `.gitignore`. No los suban.
- **Git:** antes de editar, hagan `git pull`. Hagan commits chicos para no pisarse.
