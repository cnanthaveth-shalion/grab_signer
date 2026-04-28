#!/usr/bin/env python3
"""
Ejecutor del script Frida frida_guardian_sign.js desde Python.

Requisitos en el PC:
  pip install frida frida-tools

Requisitos en Android:
  - frida-server (misma serie mayor que el cliente; p. ej. 17.x con 17.9.1)
  - USB + depuración; para resolver PID por paquete hace falta adb en PATH

Por qué falla attach al nombre largo del paquete:
  En el kernel Linux el nombre del proceso (/proc/*/comm) se trunca a 15 caracteres,
  así que Frida a veces no encuentra 'com.grabtaxi.passenger'. Este script usa
  `adb shell pidof <paquete>` y adjunta por PID numérico cuando puede.

Por qué evitar -p Grab:
  Ese texto puede coincidir con un proceso nativo auxiliar sin JVM → Java.available
  nunca será true. Usa el paquete completo o --pid del proceso principal.

Multiproceso (pidof devuelve varios PIDs):
  El primero no siempre es el proceso principal con ART. El script prueba varios
  PIDs (API Frida + adb) hasta que Java.available sea true.

Uso típico (app abierta en primer plano, adb conectado):
  python3 guardian_sign_runner.py -p com.grabtaxi.passenger -t "payload-a-firmar"

PID explícito si hay varios procesos o adb falla:
  adb shell pidof com.grabtaxi.passenger
  python3 guardian_sign_runner.py --pid 28540 -t "payload"

Spawn:
  python3 guardian_sign_runner.py -p com.grabtaxi.passenger -t "payload" --spawn

Si el probe Java falla pero el PID es correcto (anti-Frida / falso negativo):
  python3 guardian_sign_runner.py --pid 16474 --skip-java-probe --pre-delay 2 -t "payload"

Antes de cargar el script (opcional tras adjuntar / resume):
  --pre-delay SEGUNDOS

Diagnóstico rápido en consola:
  frida -U -p "$(adb shell pidof -s com.grabtaxi.passenger)" \\
    -e 'Java.perform(function(){ console.log(Java.use("java.lang.String")); });'
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import frida

# Igual que frida_guardian_sign.js: no fiarse solo de Java.available (Frida 16/17).
JAVA_PROBE_JS = """
rpc.exports = {
  probeJava: function () {
    try {
      if (typeof Java === 'undefined')
        return false;
      var ok = false;
      Java.perform(function () {
        try {
          Java.use('java.lang.String');
          ok = true;
        } catch (e) {
          ok = false;
        }
      });
      return ok;
    } catch (e) {
      return false;
    }
  }
};
"""


def load_js() -> str:
    root = Path(__file__).resolve().parent
    # _agent.js es el bundle compilado con frida-compile (Frida 17+).
    # frida_guardian_sign.js es el agente sin compilar (Frida <=16, ya obsoleto).
    compiled = root / "_agent.js"
    if compiled.exists():
        return compiled.read_text(encoding="utf-8")
    raise FileNotFoundError(
        "_agent.js no encontrado. Compila primero:\n"
        "  cd agent && npm install && npm run build"
    )


def on_message(message: dict, data: bytes | None) -> None:
    if message["type"] == "send":
        print("[script]", message.get("payload"))
    elif message["type"] == "error":
        stack = message.get("stack")
        print("[error]", message.get("description"), file=sys.stderr)
        if stack:
            print(stack, file=sys.stderr)


def pidof_via_adb(package: str) -> list[int]:
    """Devuelve PIDs del paquete (orden no garantizado si hay multiproceso)."""
    adb = shutil.which("adb")
    if not adb:
        return []
    try:
        r = subprocess.run(
            [adb, "shell", "pidof", package],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if r.returncode != 0:
            return []
        out = (r.stdout or "").strip()
        if not out:
            return []
        return [int(x) for x in out.split()]
    except (subprocess.TimeoutExpired, ValueError, OSError):
        return []


def collect_candidate_pids(device: frida.core.Device, package: str) -> list[int]:
    """Orden: frontmost (si coincide), enumerate_applications, adb pidof (sin duplicados)."""
    ordered: list[int] = []
    seen: set[int] = set()

    def add(pid: int) -> None:
        if pid > 0 and pid not in seen:
            seen.add(pid)
            ordered.append(pid)

    try:
        fm = device.get_frontmost_application()
        if fm is not None and fm.identifier == package and fm.pid > 0:
            add(fm.pid)
    except (frida.NotSupportedError, frida.OperationCancelledError):
        pass
    except Exception:
        pass

    try:
        for app in device.enumerate_applications(identifiers=[package]):
            if getattr(app, "pid", 0) > 0:
                add(app.pid)
    except Exception:
        pass

    for pid in pidof_via_adb(package):
        add(pid)

    # comm del kernel ≈ primeros 15 caracteres del paquete (p. ej. com.grabtaxi.pa)
    prefix15 = package[:15]
    try:
        for proc in device.enumerate_processes():
            name = getattr(proc, "name", "") or ""
            if name == prefix15:
                add(proc.pid)
            params = getattr(proc, "parameters", None) or {}
            if isinstance(params, dict):
                for val in params.values():
                    if isinstance(val, str) and val == package:
                        add(proc.pid)
    except Exception:
        pass

    return ordered


def attach_session_with_java(
    device: frida.core.Device,
    package: str | None,
    explicit_pid: int | None,
    probe_attempts: int = 200,
    probe_interval_s: float = 0.05,
    *,
    skip_probe: bool = False,
):
    """
    Adjunta tras comprobar Java.perform + Java.use en el proceso (o omite si skip_probe).
    """
    if explicit_pid is not None:
        candidates = [explicit_pid]
    else:
        assert package is not None
        candidates = collect_candidate_pids(device, package)
        if not candidates:
            print(
                "No hay PIDs candidatos (¿app no está en ejecución o adb sin dispositivo?).\n"
                "  Abre Grab y reintenta.  adb shell pidof com.grabtaxi.passenger\n",
                file=sys.stderr,
            )
            raise SystemExit(1)

        print(f"# PIDs candidatos ({len(candidates)}): {candidates}", file=sys.stderr)

        short = package[:15] if package else ""
        if len(package or "") > 15:
            print(
                f"# Nota: nombre de proceso en kernel truncado (~15 chars); "
                f"ej. «{short}». Se descubre PID por Frida/adb.\n",
                file=sys.stderr,
            )

    if skip_probe:
        cand = candidates[0]
        print(
            f"# --skip-java-probe: adjuntando sin verificar ART (PID {cand})\n",
            file=sys.stderr,
        )
        return device.attach(cand)

    last_java_error: BaseException | None = None

    for cand in candidates:
        print(f"# Probando PID {cand}...", file=sys.stderr)
        session = device.attach(cand)
        probe_script = session.create_script(JAVA_PROBE_JS)
        probe_script.load()
        ready = False
        try:
            for _ in range(probe_attempts):
                try:
                    if probe_script.exports_sync.probeJava():
                        ready = True
                        break
                except Exception as exc:
                    last_java_error = exc
                    break
                time.sleep(probe_interval_s)
        except Exception as exc:
            last_java_error = exc
            ready = False

        if ready:
            probe_script.unload()
            print(
                f"# PID {cand}: bridge Java OK — cargando script de firma\n",
                file=sys.stderr,
            )
            return session

        try:
            probe_script.unload()
        except Exception:
            pass
        try:
            session.detach()
        except Exception:
            pass

    print(
        "Ningún PID candidato permitió Java.perform + Java.use (ART / bridge Frida).\n"
        "- Frida-server y cliente misma serie (p. ej. 17.x).\n"
        "- Pon Grab en primer plano y reintenta.\n"
        "- Prueba: frida-ps -Uai | rg -i grab   y   adb shell pidof com.grabtaxi.passenger\n"
        "- Si la app detecta Frida, el runtime puede negar la VM: prueba otro dispositivo/emulador.\n"
        "- PID manual: --pid <número>\n",
        file=sys.stderr,
    )
    if last_java_error:
        raise SystemExit(1) from last_java_error
    raise SystemExit(1)


def main() -> int:
    ap = argparse.ArgumentParser(description="Firma con Guardian via Frida RPC (H.d)")
    ap.add_argument(
        "-p",
        "--package",
        default=None,
        help="Paquete Android (p. ej. com.grabtaxi.passenger); obligatorio con --spawn",
    )
    ap.add_argument(
        "--pid",
        type=int,
        default=None,
        help="PID del proceso a inyectar (prioridad sobre -p; útil si pidof lista varios)",
    )
    ap.add_argument(
        "-t",
        "--text",
        default=None,
        help="Payload como texto UTF-8 para H.d(String)",
    )
    ap.add_argument(
        "--bytes-json",
        default=None,
        help='Payload como JSON array de enteros, ej. \'[1,2,255]\' (ISO-8859-1)',
    )
    ap.add_argument(
        "--spawn",
        action="store_true",
        help="Arrancar la app con spawn en lugar de adjuntar a proceso en ejecución",
    )
    ap.add_argument(
        "-d",
        "--device",
        default=None,
        help="ID del dispositivo Frida (frida-ls-devices); por defecto USB",
    )
    ap.add_argument(
        "--probe-seconds",
        type=float,
        default=25.0,
        help="Segundos máx. por PID esperando ART/Java.perform (def: 25)",
    )
    ap.add_argument(
        "--skip-java-probe",
        action="store_true",
        help="Adjuntar sin comprobar Java (útil si el probe falla pero Frida sí inyecta)",
    )
    ap.add_argument(
        "--pre-delay",
        type=float,
        default=0.0,
        metavar="SEC",
        help="Esperar SEC segundos tras attach/resume antes de cargar el script",
    )
    ap.add_argument(
        "--diagnose",
        action="store_true",
        help="Ejecutar diagnóstico exhaustivo en lugar de firmar (ver qué funciona en el dispositivo)",
    )
    args = ap.parse_args()

    if bool(args.text) == bool(args.bytes_json):
        if args.text is None and args.bytes_json is None:
            if not args.diagnose:
                ap.error("indica --text o --bytes-json (o usa --diagnose para diagnóstico)")
            args.text = "test-payload"
        elif args.text is not None and args.bytes_json is not None:
            ap.error("usa solo uno: --text o --bytes-json")

    if args.spawn:
        if not args.package:
            ap.error("--spawn requiere -p / --package")
    else:
        if args.pid is None and not args.package:
            ap.error("sin --spawn indica --package o --pid")

    if args.bytes_json:
        payload: str | list[int] = json.loads(args.bytes_json)
        if not isinstance(payload, list):
            ap.error("--bytes-json debe ser un array JSON")
    else:
        payload = args.text or ""

    device = (
        frida.get_device_manager().get_device(args.device)
        if args.device
        else frida.get_usb_device(timeout=5)
    )

    js = load_js()

    spawned_pid: int | None = None
    try:
        if args.spawn:
            spawned_pid = device.spawn([args.package])
            session = device.attach(spawned_pid)
        else:
            interval = 0.05
            attempts = max(1, int(float(args.probe_seconds) / interval))
            session = attach_session_with_java(
                device,
                args.package,
                args.pid,
                probe_attempts=attempts,
                probe_interval_s=interval,
                skip_probe=bool(args.skip_java_probe),
            )
    except frida.InvalidArgumentError as exc:
        print(
            "Frida no pudo spawnear ese identificador. Comprueba el paquete:\n"
            "  frida-ps -Uai | rg -i grab\n"
            "  adb shell pm list packages | rg -i grab\n",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc

    # Con spawn: hay que resume() ANTES de cargar el script para que arranque la VM Java.
    if spawned_pid is not None:
        device.resume(spawned_pid)

    pre_delay = float(args.pre_delay or 0)
    if pre_delay > 0:
        print(f"# Esperando {pre_delay}s (--pre-delay) antes de cargar el script...", file=sys.stderr)
        time.sleep(pre_delay)

    script = session.create_script(js)
    script.on("message", on_message)
    script.load()

    exports = script.exports_sync

    if args.diagnose:
        print("# Ejecutando diagnóstico — revisa mensajes de debug más arriba", file=sys.stderr)
        results = exports.diagnose(payload)
        print("\n=== RESULTADOS DIAGNÓSTICO ===")
        for k, v in results.items():
            print(f"  {k}: {v}")
        return 0

    signed = exports.sign(payload)
    print(signed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
