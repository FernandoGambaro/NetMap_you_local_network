#!/usr/bin/env python3
"""
Descifra lo que el navegador envía/recibe en las peticiones cgi_gdpr del router TP-Link,
para ver EXACTAMENTE qué consulta hace la página (objetos, atributos, orden).

Cómo usarlo (con la sesión del navegador abierta):
  1. En el navegador (F12) > Application > Local Storage > la dirección del router:
     copia el valor de  encryptorAES  (tiene la forma  key=1234567890123456&iv=6543210987654321).
  2. En F12 > Network, abre la página que quieres entender (p. ej. Wireless > Wireless Statistics) y,
     en cada petición  cgi_gdpr,  copia el texto de  data=...  (Payload / Request) y, si quieres,
     el cuerpo de la respuesta (Response).
  3. Ejecuta:
       python3 decrypt.py --aes 'key=...&iv=...' 'rEPrv8DT...==' 't4KQdp9A...=' '@respuesta.txt'

La clave solo sirve para esa sesión: al cerrar sesión en el router queda inútil.
Funciona con pycryptodome o, si no está instalado, con el comando openssl.
"""
import argparse
import base64
import re
import subprocess
import sys
from pathlib import Path


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    for mod in ("Cryptodome", "Crypto"):          # Fedora: Cryptodome; Debian/pip: Crypto
        try:
            AES = __import__(f"{mod}.Cipher", fromlist=["AES"]).AES
            unpad = __import__(f"{mod}.Util.Padding", fromlist=["unpad"]).unpad
        except (ImportError, AttributeError):
            continue
        return unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(data), 16)
    # Sin librería: usar el comando openssl
    res = subprocess.run(["openssl", "enc", "-d", "-aes-128-cbc", "-K", key.hex(), "-iv", iv.hex()],
                         input=data, capture_output=True)
    if res.returncode != 0:
        raise ValueError(res.stderr.decode(errors="ignore").strip() or "openssl falló")
    return res.stdout


def mask_secrets(plain: str) -> str:
    """Oculta la contraseña (línea 'password=...') para poder compartir el resultado con seguridad."""
    def hide(m):
        return f"{m.group(1)}<OCULTA: {len(m.group(2))} caracteres>{m.group(3)}"
    return re.sub(r"(?im)^(password=)(.*?)(\r?)$", hide, plain)


def extract_b64(text: str) -> str:
    """Acepta 'data=...', 'sign=...\\r\\ndata=...', o la respuesta (incluso con basura o framing chunked)."""
    m = re.search(r"data=([A-Za-z0-9+/=]+)", text)
    if m:
        return m.group(1)
    cands = re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", re.sub(r"<[^>]+>", " ", text))
    return max(cands, key=len) if cands else text.strip()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--aes", required=True, help="valor de localStorage 'encryptorAES'")
    ap.add_argument("--show-secrets", action="store_true",
                    help="no ocultar la contraseña (por defecto se oculta la línea 'password=')")
    ap.add_argument("data", nargs="+", help="base64 (o 'data=...'), o @archivo con ese texto")
    args = ap.parse_args()

    m = re.search(r"key=(\d{16})&iv=(\d{16})", args.aes)
    if not m:
        sys.exit("No encuentro 'key=<16 dígitos>&iv=<16 dígitos>' en --aes")
    key, iv = m.group(1).encode(), m.group(2).encode()

    for i, item in enumerate(args.data, 1):
        text = Path(item[1:]).read_text(errors="ignore") if item.startswith("@") else item
        try:
            plain = aes_cbc_decrypt(key, iv, base64.b64decode(extract_b64(text))).decode(errors="replace")
        except Exception as e:
            plain = f"(no se pudo descifrar: {e}. ¿La clave es de esta misma sesión?)"
        if not args.show_secrets:
            plain = mask_secrets(plain)
        print(f"===== {i} =====\n{plain}\n")


if __name__ == "__main__":
    main()
