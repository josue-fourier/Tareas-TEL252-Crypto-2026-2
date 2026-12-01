"""Demostración web interactiva (PoC visual) para el video del proyecto TEL252.

Importa sin modificaciones `lamport.py` y `merkle_wots.py`, y levanta un servidor
local (solo biblioteca estándar de Python) para visualizar en vivo:
  1. Validación de Lamport, WOTS (w = 4, 16, 256) y Merkle (h = 4, w = 16).
  2. Ataque por reutilización de clave en Lamport (matriz 16x16 de 256 bits).
  3. Árbol de Merkle real en SVG (31 nodos, ruta de autenticación y estado 16+1).

Uso:
  python demo_web.py              # inicia servidor y abre el navegador
  python demo_web.py --no-browser # inicia servidor sin abrir navegador
  python demo_web.py --port 8765  # cambia el puerto local
"""
from __future__ import annotations

import argparse
import inspect
import json
import struct
import sys
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from lamport import Lamport, ataque_reutilizacion_lamport
from merkle_wots import H, MerkleTree, WOTS

UI_HTML_PATH = BASE_DIR / "demo_ui.html"


def _read_lines(path: Path, start: int, end: int) -> dict[str, Any]:
    lines = path.read_text(encoding="utf-8").splitlines()
    slice_lines = lines[start - 1 : end]
    return {
        "archivo": path.name,
        "inicio": start,
        "fin": min(end, len(lines)),
        "codigo": "\n".join(slice_lines),
    }


def _snippet(first: Any, last: Any = None) -> dict[str, Any]:
    """Trozo de código fuente desde el inicio de `first` hasta el final de `last`."""
    last = first if last is None else last
    path = Path(inspect.getsourcefile(first))
    inicio = inspect.getsourcelines(first)[1]
    lineas, ini_last = inspect.getsourcelines(last)
    return _read_lines(path, inicio, ini_last + len(lineas) - 1)


def _reconstruct_merkle_steps(arbol: MerkleTree, idx: int) -> list[dict[str, Any]]:
    """Calcula la ruta de nodos reconstruidos y hermanos para visualizar la verificación."""
    steps = []
    curr_idx = idx
    for level in range(arbol.h):
        sibling_idx = curr_idx ^ 1
        parent_idx = curr_idx >> 1
        steps.append(
            {
                "level": level,
                "node_idx": curr_idx,
                "sibling_idx": sibling_idx,
                "sibling_hash": arbol.tree[level][sibling_idx].hex(),
                "parent_level": level + 1,
                "parent_idx": parent_idx,
                "parent_hash": arbol.tree[level + 1][parent_idx].hex(),
                "is_left": (curr_idx & 1) == 0,
            }
        )
        curr_idx = parent_idx
    return steps


class DemoSession:
    """Mantiene el estado en memoria de las demostraciones interactivas."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.lamport = Lamport()
        self._reset_lamport_state()
        self._reset_merkle_state()

    # ------------------------------------------------------------------
    # PARTE 1: Validación de esquemas
    # ------------------------------------------------------------------
    def run_parte_1(self, mensaje: str = "Contrato digital TEL252") -> dict[str, Any]:
        msg_bytes = mensaje.encode("utf-8")
        msg_alt_str = f"{mensaje} (alterado)"
        msg_alt_bytes = msg_alt_str.encode("utf-8")

        hash_orig = H(msg_bytes).hex()
        hash_alt = H(msg_alt_bytes).hex()

        esquemas: list[dict[str, Any]] = []

        # 1. Lamport
        t0 = time.perf_counter()
        sk, pk = self.lamport.keygen()
        sk_otra, _ = self.lamport.keygen()
        sig = self.lamport.sign(sk, msg_bytes)
        sig_otra = self.lamport.sign(sk_otra, msg_bytes)
        ok_valida = self.lamport.verify(pk, msg_bytes, sig)
        ok_alterado = not self.lamport.verify(pk, msg_alt_bytes, sig)
        ok_otra = not self.lamport.verify(pk, msg_bytes, sig_otra)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        assert ok_valida and ok_alterado and ok_otra

        esquemas.append(
            {
                "id": "lamport",
                "nombre": "Lamport SHA-256",
                "etiqueta": "One-Time (base 2)",
                "pk_size": len(pk),
                "pk_extra": "512 hashes de 32 B",
                "sk_size": len(sk),
                "sig_size": len(sig),
                "detalle": "256 secretos revelados (1 por bit)",
                "pk_preview": pk.hex()[:24],
                "sig_preview": sig.hex()[:24],
                "tiempo_ms": round(dt_ms, 2),
                "pruebas": {
                    "valida": ok_valida,
                    "alterado_rechazado": ok_alterado,
                    "otra_clave_rechazada": ok_otra,
                },
            }
        )

        # 2. WOTS w = 4, 16, 256
        for w in (4, 16, 256):
            wots = WOTS(w=w)
            t0 = time.perf_counter()
            sk_w, pk_w = wots.keygen()
            sk_w_otra, _ = wots.keygen()
            sig_w = wots.sign(sk_w, msg_bytes)
            sig_w_otra = wots.sign(sk_w_otra, msg_bytes)
            ok_valida = wots.verify(pk_w, msg_bytes, sig_w)
            ok_alterado = not wots.verify(pk_w, msg_alt_bytes, sig_w)
            ok_otra = not wots.verify(pk_w, msg_bytes, sig_w_otra)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            assert ok_valida and ok_alterado and ok_otra

            esquemas.append(
                {
                    "id": f"wots_{w}",
                    "nombre": f"WOTS (w = {w})",
                    "etiqueta": "Equilibrio" if w == 16 else f"Base {w}",
                    "destacado": w == 16,
                    "w": w,
                    "l1": wots.l1,
                    "l2": wots.l2,
                    "l": wots.l,
                    "pk_size": len(pk_w),
                    "pk_extra": f"Comprimida ({wots.l * 32:,} B sin comprimir)".replace(",", " "),
                    "sk_size": wots.l * 32,
                    "sig_size": len(sig_w),
                    "detalle": f"l = {wots.l1} + {wots.l2} = {wots.l} cadenas (máx. {w - 1} pasos)",
                    "pk_preview": pk_w.hex()[:24],
                    "sig_preview": sig_w.hex()[:24],
                    "tiempo_ms": round(dt_ms, 2),
                    "pruebas": {
                        "valida": ok_valida,
                        "alterado_rechazado": ok_alterado,
                        "otra_clave_rechazada": ok_otra,
                    },
                }
            )

        # 3. Merkle h = 4, w = 16
        t0 = time.perf_counter()
        arbol = MerkleTree(h=4, w=16)
        otro_arbol = MerkleTree(h=4, w=16)
        sig_m = arbol.sign(msg_bytes)
        sig_m_otro = otro_arbol.sign(msg_bytes)
        ok_valida = MerkleTree.verify(arbol.root, msg_bytes, sig_m, h=4, w=16)
        ok_alterado = not MerkleTree.verify(arbol.root, msg_alt_bytes, sig_m, h=4, w=16)
        ok_otra = not MerkleTree.verify(arbol.root, msg_bytes, sig_m_otro, h=4, w=16)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        assert ok_valida and ok_alterado and ok_otra

        esquemas.append(
            {
                "id": "merkle",
                "nombre": "Árbol de Merkle (h = 4, w = 16)",
                "etiqueta": "Multi-firma con estado (16 hojas)",
                "destacado": True,
                "pk_size": len(arbol.root),
                "pk_extra": "Raíz única global (32 B)",
                "sk_size": 16 * arbol.wots.l * 32,
                "sig_size": len(sig_m),
                "detalle": "4 B idx + 2 144 B WOTS + 32 B PK + 128 B AuthPath",
                "pk_preview": arbol.root.hex()[:24],
                "sig_preview": sig_m.hex()[:24],
                "tiempo_ms": round(dt_ms, 2),
                "pruebas": {
                    "valida": ok_valida,
                    "alterado_rechazado": ok_alterado,
                    "otra_clave_rechazada": ok_otra,
                },
            }
        )

        return {
            "mensaje": mensaje,
            "mensaje_alterado": msg_alt_str,
            "hash_original": hash_orig,
            "hash_alterado": hash_alt,
            "esquemas": esquemas,
        }

    # ------------------------------------------------------------------
    # PARTE 2: Ataque por reutilización de clave en Lamport
    # ------------------------------------------------------------------
    def _reset_lamport_state(self) -> None:
        self.l_sk, self.l_pk = self.lamport.keygen()
        self.l_pares: list[tuple[bytes, bytes]] = []
        self.l_secretos: list[list[bool]] = [[False, False] for _ in range(256)]
        self.l_historial: list[dict[str, Any]] = []
        self.l_ultimo_nuevos_comprometidos: list[int] = []
        self.l_ataque_resultado: dict[str, Any] | None = None

    def lamport_reset(self) -> dict[str, Any]:
        with self._lock:
            self._reset_lamport_state()
            return self._serialize_lamport_state()

    def lamport_intercept_next(self) -> dict[str, Any]:
        with self._lock:
            if len(self.l_pares) >= 6:
                return self._serialize_lamport_state()

            k = len(self.l_pares) + 1
            msg_str = f"Pago autorizado #{k}"
            msg_bytes = msg_str.encode("utf-8")
            sig = self.lamport.sign(self.l_sk, msg_bytes)
            assert self.lamport.verify(self.l_pk, msg_bytes, sig)

            bits = self.lamport._hash_to_bits(H(msg_bytes))
            nuevos_comprometidos: list[int] = []
            for i, b in enumerate(bits):
                ya_ambos = self.l_secretos[i][0] and self.l_secretos[i][1]
                self.l_secretos[i][b] = True
                if (not ya_ambos) and self.l_secretos[i][0] and self.l_secretos[i][1]:
                    nuevos_comprometidos.append(i)

            self.l_pares.append((msg_bytes, sig))
            self.l_ultimo_nuevos_comprometidos = nuevos_comprometidos
            fijos = sum(1 for s0, s1 in self.l_secretos if not (s0 and s1))
            revelados = sum(int(s0) + int(s1) for s0, s1 in self.l_secretos)
            self.l_historial.append(
                {
                    "k": k,
                    "mensaje": msg_str,
                    "hash_hex": H(msg_bytes).hex(),
                    "bits_fijos_esperados": round(256 / (2 ** (k - 1)), 1),
                    "bits_fijos_observados": fijos,
                    "secretos_revelados": revelados,
                    "nuevos_comprometidos": len(nuevos_comprometidos),
                }
            )
            self.l_ataque_resultado = None
            return self._serialize_lamport_state()

    def lamport_forge(self) -> dict[str, Any]:
        with self._lock:
            # Si aún no se interceptan las 6 firmas, completar hasta 6
            while len(self.l_pares) < 6:
                self._lock.release()
                try:
                    self.lamport_intercept_next()
                finally:
                    self._lock.acquire()

            t0 = time.perf_counter()
            res = ataque_reutilizacion_lamport(
                pk=self.l_pk,
                firmas_observadas=self.l_pares,
                prefijo="Transferir $1000 a Mallory #",
            )
            dt_ms = (time.perf_counter() - t0) * 1000.0
            verificada = self.lamport.verify(
                self.l_pk, res["mensaje_falso"], res["firma_falsa"]
            )
            assert verificada

            msg_falso_str = res["mensaje_falso"].decode("utf-8")
            hash_falso = H(res["mensaje_falso"])
            bits_falso = self.lamport._hash_to_bits(hash_falso)

            self.l_ataque_resultado = {
                "k": res["k"],
                "mensaje_falso": msg_falso_str,
                "hash_falso": hash_falso.hex(),
                "bits_falso": bits_falso,
                "firma_size": len(res["firma_falsa"]),
                "firma_preview": res["firma_falsa"].hex()[:32],
                "secretos_revelados": res["secretos_revelados"],
                "bits_fijos": res["bits_fijos"],
                "bits_fijos_esperados": res["bits_fijos_esperados"],
                "intentos": res["intentos"],
                "intentos_esperados_teoricos": res["intentos_esperados_teoricos"],
                "intentos_esperados_dado_fijos": res["intentos_esperados_dado_fijos"],
                "verificada": verificada,
                "tiempo_ms": round(dt_ms, 2),
            }
            return self._serialize_lamport_state()

    def _serialize_lamport_state(self) -> dict[str, Any]:
        # Estado por cada uno de los 256 bits:
        # 0 = ninguno, 1 = solo bit 0, 2 = solo bit 1, 3 = ambos (comprometido)
        celdas = []
        for s0, s1 in self.l_secretos:
            if s0 and s1:
                celdas.append(3)
            elif s0:
                celdas.append(1)
            elif s1:
                celdas.append(2)
            else:
                celdas.append(0)

        fijos = sum(1 for c in celdas if c != 3)
        comprometidos = 256 - fijos
        revelados = sum(int(s0) + int(s1) for s0, s1 in self.l_secretos)

        return {
            "pk_preview": self.l_pk.hex()[:32],
            "k": len(self.l_pares),
            "celdas": celdas,
            "nuevos_comprometidos": self.l_ultimo_nuevos_comprometidos,
            "bits_fijos": fijos,
            "bits_comprometidos": comprometidos,
            "secretos_revelados": revelados,
            "historial": self.l_historial,
            "ataque": self.l_ataque_resultado,
        }

    # ------------------------------------------------------------------
    # PARTE 3: Árbol de Merkle con estado (h = 4, w = 16)
    # ------------------------------------------------------------------
    def _reset_merkle_state(self) -> None:
        t0 = time.perf_counter()
        self.arbol = MerkleTree(h=4, w=16)
        self.m_keygen_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        self.m_firmas: list[dict[str, Any]] = []
        self.m_error_17: str | None = None
        self.m_ultimo_idx: int | None = None

    def merkle_reset(self) -> dict[str, Any]:
        with self._lock:
            self._reset_merkle_state()
            return self._serialize_merkle_state()

    def merkle_get_state(self) -> dict[str, Any]:
        with self._lock:
            return self._serialize_merkle_state()

    def merkle_sign_next(self) -> dict[str, Any]:
        with self._lock:
            num = self.arbol.next_index + 1
            if self.arbol.next_index >= self.arbol.num_leaves:
                msg_str = f"Transacción #{num} - Ilegal"
                try:
                    self.arbol.sign(msg_str.encode("utf-8"))
                except ValueError as exc:
                    self.m_error_17 = str(exc)
                return self._serialize_merkle_state(bloqueado=True, mensaje_intentado=msg_str)

            msg_str = f"Transacción #{num}"
            msg_bytes = msg_str.encode("utf-8")
            t0 = time.perf_counter()
            sig = self.arbol.sign(msg_bytes)
            ok = MerkleTree.verify(self.arbol.root, msg_bytes, sig, h=4, w=16)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            assert ok

            idx = struct.unpack(">I", sig[:4])[0]
            wots_pk_offset = 4 + self.arbol.wots.l * 32
            wots_pk = sig[wots_pk_offset : wots_pk_offset + 32]
            steps = _reconstruct_merkle_steps(self.arbol, idx)

            registro = {
                "numero": num,
                "idx": idx,
                "mensaje": msg_str,
                "msg_hash": H(msg_bytes).hex(),
                "wots_pk_hash": wots_pk.hex(),
                "leaf_hash": self.arbol.tree[0][idx].hex(),
                "sig_size": len(sig),
                "wots_sig_size": self.arbol.wots.l * 32,
                "auth_path_size": self.arbol.h * 32,
                "verificada": ok,
                "tiempo_ms": round(dt_ms, 2),
                "steps": steps,
            }
            self.m_firmas.append(registro)
            self.m_ultimo_idx = idx
            self.m_error_17 = None
            return self._serialize_merkle_state()

    def _serialize_merkle_state(
        self, bloqueado: bool = False, mensaje_intentado: str | None = None
    ) -> dict[str, Any]:
        levels = [
            [node.hex() for node in self.arbol.tree[lvl]]
            for lvl in range(self.arbol.h + 1)
        ]
        return {
            "h": self.arbol.h,
            "w": self.arbol.w,
            "num_leaves": self.arbol.num_leaves,
            "next_index": self.arbol.next_index,
            "root": self.arbol.root.hex(),
            "keygen_ms": self.m_keygen_ms,
            "levels": levels,
            "firmas": self.m_firmas,
            "ultimo_idx": self.m_ultimo_idx,
            "agotado": self.arbol.next_index >= self.arbol.num_leaves,
            "bloqueado": bloqueado,
            "mensaje_intentado": mensaje_intentado,
            "error_17": self.m_error_17,
        }

    # ------------------------------------------------------------------
    # Código fuente real para el visor de código
    # ------------------------------------------------------------------
    def get_source_snippets(self) -> dict[str, Any]:
        # Las líneas se calculan desde el código, así siguen calzando si alguien edita los módulos.
        return {
            "parte1": [
                _snippet(WOTS.keygen, WOTS.verify),
                _snippet(Lamport.sign, Lamport.verify),
            ],
            "parte2": [
                _snippet(ataque_reutilizacion_lamport),
            ],
            "parte3": [
                _snippet(MerkleTree, MerkleTree.sign),
                _snippet(MerkleTree.verify),
            ],
        }


SESSION = DemoSession()


class DemoRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        # Mantener la consola limpia durante la grabación
        return

    def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, html_bytes: bytes) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html_bytes)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(html_bytes)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        data = self.rfile.read(length)
        return json.loads(data.decode("utf-8"))

    def do_GET(self) -> None:
        if self.path in ("/", "/index.html"):
            if not UI_HTML_PATH.exists():
                self.send_error(HTTPStatus.NOT_FOUND, "No se encontró demo_ui.html")
                return
            self._send_html(UI_HTML_PATH.read_bytes())
        elif self.path == "/api/state":
            self._send_json(
                {
                    "lamport": SESSION._serialize_lamport_state(),
                    "merkle": SESSION.merkle_get_state(),
                }
            )
        elif self.path == "/api/source":
            self._send_json(SESSION.get_source_snippets())
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        try:
            body = self._read_json_body()
            if self.path == "/api/parte1/run":
                mensaje = str(body.get("mensaje", "Contrato digital TEL252")).strip()
                if not mensaje:
                    mensaje = "Contrato digital TEL252"
                self._send_json(SESSION.run_parte_1(mensaje))
            elif self.path == "/api/parte2/reset":
                self._send_json(SESSION.lamport_reset())
            elif self.path == "/api/parte2/intercept":
                self._send_json(SESSION.lamport_intercept_next())
            elif self.path == "/api/parte2/forge":
                self._send_json(SESSION.lamport_forge())
            elif self.path == "/api/parte3/reset":
                self._send_json(SESSION.merkle_reset())
            elif self.path == "/api/parte3/sign":
                self._send_json(SESSION.merkle_sign_next())
            else:
                self.send_error(HTTPStatus.NOT_FOUND)
        except Exception as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.INTERNAL_SERVER_ERROR)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Demo web interactiva (PoC visual) — Proyecto TEL252."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Host local (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Puerto local (default: 8765)")
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="No abrir automáticamente el navegador.",
    )
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), DemoRequestHandler)
    url = f"http://{args.host}:{args.port}/"

    print("=" * 68)
    print("  DEMO VISUAL TEL252 — Hashquantum (Grupo 12)")
    print(f"  Servidor local activo en: {url}")
    print("  Atajos en pantalla: [1][2][3] cambiar parte | [Espacio] acción | [C] código")
    print("  Presiona Ctrl+C para detener.")
    print("=" * 68)

    if not args.no_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor detenido.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
