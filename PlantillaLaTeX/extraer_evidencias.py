#!/usr/bin/env python3
"""
Script de extracción forense de artefactos en memoria física (RAW)
Conforme a ISO/IEC 27037: preserva la evidencia original (.lime) y opera
exclusivamente sobre la copia de trabajo (.raw).
"""

import hashlib
import mmap
import os
import re
from datetime import datetime

LIME_PATH = "/mnt/mac/evidencias.lime"
RAW_PATH = "/mnt/mac/evidencias.raw"
OUTPUT_DIR = "/home/alvlope/Evidencias"
OUTPUT_REPORT = os.path.join(OUTPUT_DIR, "analisis.txt")


def calcular_sha256(ruta, bloque=65536):
    if not os.path.exists(ruta):
        return "ARCHIVO NO ENCONTRADO"
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        while chunk := f.read(bloque):
            h.update(chunk)
    return h.hexdigest()


def extraer_evidencias():
    print("[*] Iniciando análisis forense sobre memoria física...")
    inicio = datetime.now()

    # Asegurar que el directorio de destino existe
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    # 1. Cadena de custodia (Hashes SHA-256)
    print("[*] Calculando hashes SHA-256 (cadena de custodia)...")
    hash_lime = calcular_sha256(LIME_PATH)
    hash_raw = calcular_sha256(RAW_PATH)

    if not os.path.exists(RAW_PATH):
        print(f"[!] Error: No se encuentra {RAW_PATH}. Verifica el montaje en /mnt/mac.")
        return

    tamano_gb = os.path.getsize(RAW_PATH) / (1024 ** 3)

    procesos_argv = set()
    comandos_shell = set()
    variables_entorno = set()
    urls_web = set()
    red_ips = set()
    artefactos_kernel = set()

    # Patrones compilados en bytes para búsqueda rápida en mmap
    re_argv = re.compile(
        rb"(?:/usr/bin/|/bin/|/sbin/|/usr/sbin/)?"
        rb"(bash|zsh|sh|ssh|sshd|ping|sleep|firefox|firefox-esr|insmod|rmmod|lsmod|python3|curl|wget|nmap|nc|netcat|sudo|su|mount)"
        rb"\x00(?:[\x20-\x7e]{1,100}\x00){1,8}"
    )

    re_shell = re.compile(
        rb"(?:^|\x00|\n)"
        rb"((?:sudo\s+|insmod\s+|ping\s+|ssh\s+|firefox\s+|sleep\s+|mount\s+|ls\s+|cd\s+|cat\s+|grep\s+|vol\s+|python3\s+|uname\s+|ip\s+|ifconfig\s+|netstat\s+|ss\s+)"
        rb"[\x20-\x7e]{2,120})"
        rb"(?:\x00|\n)"
    )

    re_env = re.compile(
        rb"(?:^|\x00)"
        rb"((?:USER|LOGNAME|HOME|PWD|OLDPWD|SHELL|SSH_CLIENT|SSH_CONNECTION|SSH_TTY|DISPLAY|XDG_SESSION_TYPE)=[\x20-\x7e]{1,120})"
        rb"\x00"
    )

    re_url = re.compile(
        rb"(https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[\x21-\x7e]{0,120})?)"
    )

    re_ip_red = re.compile(
        rb"([\x20-\x7e]{0,40}(?:\b(?:192\.168|10\.|172\.(?:1[6-9]|2[0-9]|3[0-1]))\.[0-9]{1,3}\.[0-9]{1,3}\b)[\x20-\x7e]{0,40})"
    )

    re_banner = re.compile(
        rb"(Linux version 6\.8\.11-amd64[^\x00\n]{10,120})"
    )

    print(f"[*] Escaneando {tamano_gb:.2f} GB de memoria RAM física...")
    with open(RAW_PATH, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

        # Procesos y sus argumentos reales (argv)
        for m in re_argv.finditer(mm):
            linea = m.group(0).replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
            if 5 <= len(linea) <= 220:
                procesos_argv.add(linea)

        # Comandos ejecutados en consola / historial en memoria
        for m in re_shell.finditer(mm):
            cmd = m.group(1).decode("utf-8", errors="ignore").strip()
            if 5 <= len(cmd) <= 150:
                comandos_shell.add(cmd)

        # Variables de entorno activas
        for m in re_env.finditer(mm):
            env = m.group(1).decode("utf-8", errors="ignore").strip()
            variables_entorno.add(env)

        # URLs visitadas / tráfico HTTP(S)
        filtros_ruido_url = (
            b"w3.org", b"schemas.", b"mozilla.org", b"mozilla.com",
            b"firefox.com", b"ubuntu.com", b"debian.org", b"kali.org/pool",
            b"fedoraproject.org", b"gnome.org", b"freedesktop.org"
        )
        for m in re_url.finditer(mm):
            raw_url = m.group(1)
            if not any(ruido in raw_url for ruido in filtros_ruido_url):
                urls_web.add(raw_url.decode("utf-8", errors="ignore"))

        # Direcciones IP privadas y contexto de conexión
        for m in re_ip_red.finditer(mm):
            ctx = m.group(1).decode("utf-8", errors="ignore").strip()
            if len(ctx) >= 8:
                red_ips.add(ctx)

        # Banner del núcleo capturado
        for m in re_banner.finditer(mm):
            artefactos_kernel.add(m.group(1).decode("utf-8", errors="ignore").strip())

        mm.close()

    # Escribir informe estructurado en /home/alvlope/Evidencias/analisis.txt
    with open(OUTPUT_REPORT, "w", encoding="utf-8") as out:
        out.write("=" * 80 + "\n")
        out.write("INFORME DE EXTRACCIÓN FORENSE EN MEMORIA FÍSICA (RAW)\n")
        out.write(f"Fecha de análisis: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        out.write("=" * 80 + "\n\n")

        out.write("[1] CADENA DE CUSTODIA E INTEGRIDAD (ISO/IEC 27037)\n")
        out.write("-" * 80 + "\n")
        out.write(f"Evidencia original : {LIME_PATH}\n")
        out.write(f"SHA-256 original   : {hash_lime}\n")
        out.write(f"Copia de trabajo   : {RAW_PATH} ({tamano_gb:.2f} GB)\n")
        out.write(f"SHA-256 trabajo    : {hash_raw}\n\n")

        out.write("[2] IDENTIFICACIÓN DEL NÚCLEO EN MEMORIA (KERNEL BANNER)\n")
        out.write("-" * 80 + "\n")
        for b in sorted(artefactos_kernel)[:10]:
            out.write(f"  {b}\n")
        out.write("\n")

        out.write("[3] VARIABLES DE ENTORNO DE SESIÓN RECUPERADAS\n")
        out.write("-" * 80 + "\n")
        for e in sorted(variables_entorno)[:60]:
            out.write(f"  {e}\n")
        out.write("\n")

        out.write("[4] PROCESOS EN EJECUCIÓN Y ARGUMENTOS (ARGV)\n")
        out.write("-" * 80 + "\n")
        for p in sorted(procesos_argv)[:100]:
            out.write(f"  {p}\n")
        out.write("\n")

        out.write("[5] HISTORIAL DE COMANDOS EN CONSOLA (BASH / SHELL)\n")
        out.write("-" * 80 + "\n")
        for c in sorted(comandos_shell)[:100]:
            out.write(f"  {c}\n")
        out.write("\n")

        out.write("[6] ACTIVIDAD DE RED E IPS LOCALES/REMOTAS DETECTADAS\n")
        out.write("-" * 80 + "\n")
        for r in sorted(red_ips)[:100]:
            out.write(f"  {r}\n")
        out.write("\n")

        out.write("[7] ARTEFACTOS DE NAVEGACIÓN WEB (URLS EN MEMORIA)\n")
        out.write("-" * 80 + "\n")
        for u in sorted(urls_web)[:100]:
            out.write(f"  {u}\n")
        out.write("\n")

    duracion = (datetime.now() - inicio).total_seconds()
    print(f"[+] Análisis completado en {duracion:.1f} segundos.")
    print(f"[+] Informe guardado en: {OUTPUT_REPORT}")


if __name__ == "__main__":
    extraer_evidencias()
