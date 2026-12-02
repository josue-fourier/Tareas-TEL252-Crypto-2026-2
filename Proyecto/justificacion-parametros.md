# Por qué w = 16 y h = 4 (respaldo bibliográfico)

Respuesta a lo que pidió la profesora en la presentación (2-dic). Todas las fuentes ya están en `informe-tel252/referencias.bib` (claves entre corchetes). Las citas son textuales y las revisé en las fuentes.

## w = 16 (parámetro de Winternitz)

**1. Es el valor que fijan los estándares.**
- **RFC 8391 (XMSS) [rfc8391], §3.1.1:** «Choices of w are limited to the values 4 and 16 since these values yield optimal trade-offs and easy implementation.»
- **RFC 8391, §6 (Rationale):** «We suggest the value w = 16 for the Winternitz parameter. No bigger values are included since the decrease in signature size then becomes less significant. Furthermore, the value w = 16 considerably simplifies the implementations […] we do allow w = 4 but limit the specified parameter sets to w = 16 for efficiency reasons.» Todos los conjuntos de parámetros XMSS y XMSS^MT usan w = 16. NIST SP 800-208 [nist800208] adopta estos conjuntos.
- **FIPS 205 (SLH-DSA) [fips205], §11, Tabla 2:** los 12 conjuntos de parámetros usan lg_w = 4, es decir, w = 16.
- **RFC 8554 (LMS) [rfc8554], §4.1:** «The value of w describes a space/time trade-off; increasing the value of w will cause the signature to shrink […] while increasing the amount of time needed […]» y «it has little effect on security». Ojo: en LMS, `w` es el número de bits por dígito, así que su W4 es nuestro w = 16. LMOTS_SHA256_N32_W4 tiene p = 67 cadenas, las mismas 67 que tenemos nosotros.

**2. Lo confirman nuestras propias mediciones** (`codigo/resultados.json`, WOTS, N = 10 000):

| Cambio | Firma | Verificar |
|---|---|---|
| w = 4 → 16 | 4 256 → 2 144 B (−50 %) | 0,090 → 0,154 ms (×1,7) |
| w = 16 → 256 | 2 144 → 1 088 B (−49 %) | 0,154 → 1,243 ms (×8,1) |

Cada paso reduce la firma a la mitad, pero el segundo cuesta 8 veces más tiempo, y el primero menos de 2. El punto de equilibrio está en w = 16, lo mismo que dice la RFC 8391 en su §6 («the decrease in signature size then becomes less significant»). Además, con w = 16 cada dígito es un nibble (un carácter hexadecimal), y eso simplifica el código.

## h = 4 (altura del árbol)

**1. h define cuántas firmas permite una clave (2^h) y cuánto cuesta generarla.**
- **RFC 8391, §5.3.1:** «Increasing the height allows using a key pair for more signatures, but it also increases the signature size and slows down key generation, signing, and verification.»
- **RFC 8554, §6.4:** «the sole drawback for a single LMS tree is the time it takes to generate the public key; as every LM-OTS public key needs to be generated».

Por eso h se elige según la aplicación. En producción se usa h = 10 a 20 (XMSS: 10, 16 y 20; LMS: 5 a 25). **h = 4 no es un parámetro de producción, y hay que decirlo así:** lo elegimos para la prueba de concepto, por tres razones.

**2. Razones para h = 4 en la PoC:**
- **Se puede agotar en vivo:** 2^4 = 16 firmas permiten mostrar en la demo que el firmante rechaza la decimoséptima. Es la propiedad *stateful* que exige el SP 800-208. Con h = 10 harían falta 1 024 firmas.
- **Es un bloque real de un estándar:** en FIPS 205, Tabla 2, **SLH-DSA-SHA2-256f** usa n = 32, w = 16 y **h′ = 4** (la altura de cada árbol XMSS del hiperárbol, con d = 17 capas). Nuestro árbol (SHA-256, n = 32, w = 16, h = 4) tiene exactamente las dimensiones de una capa de ese conjunto estandarizado.
- **Los resultados se extrapolan sin perder validez:** h solo suma 32 B por nivel a la firma. Nuestra fórmula |σ| = 2 144 + 32 + 32h + 4 = 2 180 + 32h da 2 500, 2 692 y 2 820 B para h = 10, 16 y 20. Son **exactamente** los tamaños de XMSS-SHA2_10/16/20_256 en la RFC 8391, Tabla 3. Lo único que crece de forma exponencial es la generación de claves (∝ 2^h): medimos 5,25 ms con h = 4, así que en Python puro h = 20 tomaría unos 2^16 × 5,25 ms ≈ 6 min. Esa es la razón práctica para no usar h = 20 en un benchmark de 10 000 repeticiones.

## Frase corta para el informe o para responderle

> Elegimos w = 16 porque es el valor de todos los conjuntos de parámetros de XMSS (RFC 8391, §6; NIST SP 800-208) y de SLH-DSA (FIPS 205, Tabla 2, lg_w = 4), y porque nuestras mediciones muestran el mismo compromiso: pasar de w = 4 a 16 reduce la firma a la mitad con 1,7 veces el tiempo de verificación, mientras que pasar a w = 256 la reduce otra vez a la mitad, pero a 8 veces el costo. Elegimos h = 4 por ser una prueba de concepto: permite agotar las 16 claves en la demostración, coincide con la altura h′ = 4 de cada árbol en SLH-DSA-SHA2-256f (FIPS 205) y, como h solo suma 32 B por nivel a la firma, nuestra fórmula reproduce exactamente los tamaños de XMSS con h = 10, 16 y 20 (RFC 8391, Tabla 3). En producción, h se elige según el número de firmas que se necesiten (2^h) y el tiempo de generación de claves que se tolere (RFC 8391, §5.3.1; RFC 8554, §6.4).
