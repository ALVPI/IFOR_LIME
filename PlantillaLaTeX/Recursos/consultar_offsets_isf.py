import json
import lzma

ruta_isf = "kali-6.8.11-amd64.json.xz"
estructura = "task_struct"  # Puedes cambiarlo por "mm_struct", "cred", "file", etc.

with lzma.open(ruta_isf, "rt", encoding="utf-8") as f:
    isf = json.load(f)

print(f"=== Metadatos ISF ===")
print("Banner:", isf["symbols"]["linux_banner"])

print(f"\n=== Desplazamientos (offsets) de '{estructura}' ===")
campos = isf["user_types"][estructura]["fields"]
for nombre, info in sorted(campos.items(), key=lambda x: x[1]["offset"]):
    print(f"  offset +{info['offset']:<5} (0x{info['offset']:04x}) -> {nombre}  ({info['type']['kind']})")
