#!/usr/bin/env python3
"""
Lista los clientes WiFi de un router/AP TP-Link con el protocolo cgi_gdpr.
Basado en tu script: el cifrado (RSA/AES) y el uso de curl se conservan tal cual.

Uso:
  python3 tplink_wifi.py --config config.ini --probe   # prueba combinaciones y dice cuál funciona con tu router
  python3 tplink_wifi.py --config config.ini --debug   # muestra cada paso con las respuestas crudas
  python3 tplink_wifi.py --config config.ini           # lista legible
  python3 tplink_wifi.py --config config.ini --json    # salida para NetMap (bin/wifi.php)

Requiere: curl y pycryptodome  (sudo apt install python3-pycryptodome)
"""
import argparse
import base64
import configparser
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

try:    # pycryptodomex (Fedora/RHEL: python3-pycryptodomex) instala el módulo 'Cryptodome'
    from Cryptodome.Cipher import AES, PKCS1_v1_5
    from Cryptodome.PublicKey import RSA
    from Cryptodome.Util.Padding import pad, unpad
except ImportError:
    try:    # pycryptodome (Debian/Ubuntu: python3-pycryptodome; o pip) instala el módulo 'Crypto'
        from Crypto.Cipher import AES, PKCS1_v1_5
        from Crypto.PublicKey import RSA
        from Crypto.Util.Padding import pad, unpad
    except ImportError as _e:
        # Error legible (y en JSON si lo llama NetMap) en vez de un traceback
        try:
            import Crypto
            _where = (f"existe un módulo 'Crypto' en {Crypto.__file__} (versión {getattr(Crypto, '__version__', '?')}) "
                      "pero no es pycryptodome (probablemente la librería antigua 'pycrypto')")
        except ImportError:
            _where = "no hay ningún módulo 'Cryptodome' ni 'Crypto'"
        _msg = (f"Este Python ({sys.executable}) no tiene pycryptodome: {_where}. Detalle: {_e}. "
                "Instálalo: Fedora/RHEL: sudo dnf install python3-pycryptodomex | "
                "Debian/Ubuntu: sudo apt install python3-pycryptodome | cualquiera: pip install pycryptodomex. "
                "(o indica en config.php ('python') el intérprete que sí lo tiene: 'which python')")
        if "--json" in sys.argv:
            print(json.dumps({"ok": False, "error": _msg}))
        else:
            print("ERROR:", _msg, file=sys.stderr)
        sys.exit(1)

DEBUG = False


def dbg(title, text=""):
    if DEBUG:
        text = str(text)
        print(f"--- {title}" + (f"\n{text[:1500]}" if text else ""), file=sys.stderr)


class GDPRError(Exception):
    pass


# Llamada normal (sin cifrar) que la web hace varias veces tras el login
INFO_BODY = ("[IGD_DEV_INFO#0,0,0,0,0,0#0,0,0,0,0,0]0,3\r\nmodelName\r\ndescription\r\nX_TP_isFD\r\n"
             "[ETH_SWITCH#0,0,0,0,0,0#0,0,0,0,0,0]1,1\r\nnumberOfVirtualPorts\r\n"
             "[IGD_DEV_INFO#0,0,0,0,0,0#0,0,0,0,0,0]2,3\r\nX_TP_SupportedLanguages\r\n"
             "X_TP_CurrentLanguage\r\nX_TP_LanguageSetByUser\r\n"
             "[MULTIMODE#0,0,0,0,0,0#0,0,0,0,0,0]3,1\r\nmode\r\n"
             "[/cgi/info#0,0,0,0,0,0#0,0,0,0,0,0]4,0\r\n")
# Primera petición CIFRADA que hace la web tras el login (descifrada desde una captura del navegador)
LANG_QUERY = ("1\r\n[IGD_DEV_INFO#0,0,0,0,0,0#0,0,0,0,0,0]0,3\r\nX_TP_SupportedLanguages\r\n"
              "X_TP_CurrentLanguage\r\nX_TP_LanguageSetByUser\r\n")


BROWSER_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/120.0.0.0 Safari/537.36")


def dechunk(raw):
    """
    Quita el framing 'chunked' (tamaño en hex + datos) aunque el router lo envíe con LF en vez de CRLF
    o sin la cabecera Transfer-Encoding. Si el texto no empieza como un chunk, lo devuelve intacto.
    """
    out, pos = "", 0
    first = True
    while True:
        m = re.compile(r"[ \t]*([0-9a-fA-F]{1,8})[ \t]*\r?\n").match(raw, pos)
        if not m:
            return raw if first else out
        size = int(m.group(1), 16)
        first = False
        if size == 0:
            return out
        out += raw[m.end():m.end() + size]
        pos = m.end() + size
        if raw.startswith("\r\n", pos):
            pos += 2
        elif raw.startswith("\n", pos):
            pos += 1


def find_base64(raw):
    """Último recurso: el trozo más largo con forma de base64 dentro de la respuesta."""
    text = re.sub(r"<[^>]+>", " ", raw)
    cands = re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text)
    return max(cands, key=len) if cands else raw


def html_summary(raw):
    """Resumen corto de una página HTML de error: título, destino de redirección y texto."""
    parts = []
    t = re.search(r"<title>(.*?)</title>", raw, re.IGNORECASE | re.DOTALL)
    if t:
        parts.append(f"título={t.group(1).strip()!r}")
    r = re.search(r"location(?:\.href)?\s*=\s*[\"']([^\"']+)", raw, re.IGNORECASE)
    if r:
        parts.append(f"redirige a {r.group(1)!r}")
    txt = re.sub(r"\s+", " ", re.sub(r"<script.*?</script>|<style.*?</style>|<[^>]+>", " ", raw, flags=re.DOTALL | re.IGNORECASE)).strip()
    if txt:
        parts.append(f"texto={txt[:140]!r}")
    return "; ".join(parts) or f"cuerpo={raw[:140]!r}"


def load_config(path):
    p = Path(path)
    if not p.is_absolute():
        p = Path(__file__).resolve().parent / p
    if not p.exists():
        raise GDPRError(f"No se encontró el archivo de configuración: {p}")
    cfg = configparser.ConfigParser()
    cfg.read(p, encoding="utf-8")
    try:
        return cfg["router"]["url"].strip(), cfg["router"]["password"].strip()
    except KeyError as e:
        raise GDPRError(f"Falta la clave {e} en la sección [router] de {p}")


class TPLinkGDPRCurlClient:
    def __init__(self, base_url, password, referer="/mainFrame.htm", root=False, http10=False,
                 xhr=False, ua=BROWSER_UA, headers=None, info=True, params_via="cgi8", page=True, menu=False,
                 keepalive=True, pause=1.5, preload=True,
                 login_user="admin", hash_user="admin"):
        self.login_user = login_user     # usuario que se envía dentro del login (el router lo ignora al validar)
        self.preload = preload           # imitar la carga de la página de login antes del login
        self.keepalive = keepalive       # usar UNA conexión TCP persistente para todas las peticiones (como el navegador)
        self.pause = pause               # segundos de espera entre peticiones (el navegador no las lanza en ráfaga)
        self._requests = 0
        self._conn = None
        self.extra_cookies = {}
        self.menu = menu                 # desactivado por defecto para TL-WR841HP (evita HTTP 500 en LANG_QUERY)
        self.after_login = []            # [(endpoint, texto plano)] peticiones cifradas a enviar justo tras el login
        self.logout_payload = None       # texto plano del cierre de sesión (por defecto, una suposición)
        self.step = ""                   # paso en curso, para que los errores digan dónde ocurrieron
        self.logged_in = False           # ¿hay sesión abierta en el router?
        self.logout_done = False         # evita repetir logout en finally si ya se ejecutó
        self.logout_ok = None            # resultado del cierre de sesión (None = no se intentó)
        self.logout_reply = ""           # lo que respondió el router al cierre de sesión
        self.page = page                 # cargar /mainFrame.htm y /main/wlStats.htm antes de consultar, como la web
        self.info = info                 # replicar la llamada 'cgi?1&1&1&1&8' que hace el navegador tras el login
        self.params_via = params_via     # 'cgi8' (como el navegador) o 'getParm'
        self.session_info = ""
        self.xhr = xhr                   # enviar X-Requested-With: XMLHttpRequest
        self.ua = ua                     # User-Agent (None = el de curl)
        self.extra_headers = headers or []   # cabeceras adicionales "Nombre: valor"
        self.last_headers = ""
        self.referer_main = referer      # Referer de las consultas posteriores al login (None = sin Referer)
        self.root = root                 # ¿pedir GET / después del login?
        self.http10 = http10             # forzar HTTP/1.0 (algunos httpd embebidos reinician HTTP/1.1)
        self.base_url = base_url.rstrip("/")
        self.password = password
        fd, self.cookie_file = tempfile.mkstemp(prefix="tplink_")
        os.close(fd)
        self.aes_key_str = "".join(str(b % 10) for b in os.urandom(16)).encode()
        self.aes_iv_str = "".join(str(b % 10) for b in os.urandom(16)).encode()
        self.nn = self.ee = self.seq = None
        self.token = None
        self.pwd_hash = hashlib.md5(f"{hash_user}{password}".encode()).hexdigest()

    # ---------- HTTP con curl ----------
    def cookie_names(self):
        names = []
        if os.path.exists(self.cookie_file):
            for line in Path(self.cookie_file).read_text(errors="ignore").splitlines():
                f = line.replace("#HttpOnly_", "").split("\t")
                if len(f) >= 7 and not line.startswith("# "):
                    names.append(f[5])
        names += [k for k in self.extra_cookies if k not in names]
        return names

    def cookie_pairs(self):
        """Cookies del archivo de curl como diccionario nombre -> valor."""
        pairs = {}
        if os.path.exists(self.cookie_file):
            for line in Path(self.cookie_file).read_text(errors="ignore").splitlines():
                f = line.replace("#HttpOnly_", "").split("\t")
                if len(f) >= 7 and not line.startswith("# "):
                    pairs[f[5]] = f[6]
        pairs.update(getattr(self, "extra_cookies", {}))
        return pairs

    def _socket_request(self, method, endpoint, body="", referer="/", with_token=False):
        u = urlparse(self.base_url)
        port = u.port or (443 if u.scheme == "https" else 80)
        try:
            sock = socket.create_connection((u.hostname, port), timeout=10)
            if u.scheme == "https":
                sock = ssl._create_unverified_context().wrap_socket(sock, server_hostname=u.hostname)
        except OSError as e:
            raise GDPRError(f"{method} {endpoint}: no se pudo conectar por socket: {e}")
        payload = body.encode()
        lines = [f"{method} {endpoint} HTTP/1.1", f"Host: {u.netloc}", "Connection: close",
                 "Accept: */*", "Accept-Language: es-ES,es;q=0.9,en;q=0.8"]
        if self.ua:
            lines.append(f"User-Agent: {self.ua}")
        if referer is not None:
            lines.append(f"Referer: {self.base_url}{referer}")
        if self.xhr:
            lines.append("X-Requested-With: XMLHttpRequest")
        lines += list(self.extra_headers)
        if method == "POST":
            lines += [f"Origin: {self.base_url}", "Content-Type: text/plain", f"Content-Length: {len(payload)}"]
        if with_token and self.token:
            lines.append(f"TokenID: {self.token}")
        cookies = self.cookie_pairs()
        if cookies:
            lines.append("Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items()))
        data = b""
        try:
            sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + payload)
            sock.settimeout(8)
            while True:
                part = sock.recv(65536)
                if not part:
                    break
                data += part
        except socket.timeout:
            pass                      # el router a veces no cierra la conexión: se usa lo recibido
        except OSError as e:
            if not data:
                raise GDPRError(f"{method} {endpoint}: error de socket: {e}")
        finally:
            sock.close()
        if data.startswith(b"HTTP/"):
            head, _, rest = data.partition(b"\r\n\r\n")
        else:                                  # respuesta sin cabeceras (HTTP/0.9): todo es cuerpo
            head, rest = b"", data
        head_txt = head.decode(errors="ignore")
        self.last_headers = head_txt
        m = re.match(r"HTTP/\S+\s+(\d+)", head_txt)
        code = m.group(1) if m else "000"
        for ck in re.findall(r"(?im)^set-cookie:\s*([^=;\s]+)=([^;\r\n]*)", head_txt):
            if not hasattr(self, "extra_cookies"):
                self.extra_cookies = {}
            self.extra_cookies[ck[0]] = ck[1]
        text = dechunk(rest.decode(errors="ignore"))
        dbg(f"{method} {endpoint} (socket) -> HTTP {code}", text)
        dbg(f"cabeceras de respuesta {method} {endpoint}", head_txt)
        return code, text

    def _pace(self):
        if self.pause and self._requests > 0:
            time.sleep(self.pause)
        self._requests += 1

    def _close_conn(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def _http_request(self, method, endpoint, body="", referer="/", with_token=False):
        """Transporte con http.client y conexión persistente (keep-alive), como hace el navegador."""
        import http.client
        u = urlparse(self.base_url)
        if self._conn is None:
            port = u.port or (443 if u.scheme == "https" else 80)
            if u.scheme == "https":
                self._conn = http.client.HTTPSConnection(u.hostname, port, timeout=20, context=ssl._create_unverified_context())
            else:
                self._conn = http.client.HTTPConnection(u.hostname, port, timeout=20)
        headers = {"Accept": "*/*", "Accept-Language": "es-ES,es;q=0.9,en;q=0.8", "Connection": "keep-alive", "DNT": "1"}
        if self.ua:
            headers["User-Agent"] = self.ua
        if referer is not None:
            headers["Referer"] = f"{self.base_url}{referer}"
        if self.xhr:
            headers["X-Requested-With"] = "XMLHttpRequest"
        for h in self.extra_headers:
            k, _, v = h.partition(":")
            headers[k.strip()] = v.strip()
        data = None
        if method == "POST":
            data = body.encode()
            headers.update({"Origin": self.base_url, "Content-Type": "text/plain"})
        if with_token and self.token:
            headers["TokenID"] = self.token
        if self.extra_cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.extra_cookies.items())
        try:
            self._conn.request(method, endpoint, body=data, headers=headers)
            resp = self._conn.getresponse()
        except (OSError, http.client.HTTPException) as e:
            self._close_conn()
            raise GDPRError(f"[paso {self.step or '?'}] {method} {endpoint}: {e}")
        self.last_headers = f"HTTP/1.1 {resp.status} {resp.reason}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in resp.getheaders())
        for sc in resp.msg.get_all("Set-Cookie") or []:
            name, _, rest = sc.partition("=")
            value = rest.split(";")[0]
            if value == "deleted" or "1970" in sc:
                self.extra_cookies.pop(name.strip(), None)
            else:
                self.extra_cookies[name.strip()] = value
        try:
            text = resp.read().decode(errors="ignore")
        except (http.client.HTTPException, ValueError, OSError) as e:
            # El router declara 'chunked' en sus páginas de error sin cumplir el formato
            self._close_conn()
            if resp.status >= 400:
                inv = " El router invalidó la sesión (Set-Cookie: JSESSIONID=deleted)." if "deleted" in self.last_headers else ""
                raise GDPRError(f"[paso {self.step or '?'}] el router respondió HTTP {resp.status} a {method} {endpoint}.{inv}")
            raise GDPRError(f"[paso {self.step or '?'}] no se pudo leer la respuesta de {method} {endpoint}: {e}")
        if resp.will_close:
            self._close_conn()
        dbg(f"{method} {endpoint} (keep-alive) -> HTTP {resp.status}", text)
        dbg(f"cabeceras de respuesta {method} {endpoint}", self.last_headers)
        return str(resp.status), text

    def _curl(self, method, endpoint, body="", referer="/", with_token=False):
        self._pace()
        if self.keepalive:
            return self._http_request(method, endpoint, body, referer, with_token)
        hdr_file = self.cookie_file + ".hdr"
        # --raw: no interpretar 'chunked' (el router declara chunked y envía HTML sin formato)
        cmd = ["curl", "-sS", "--raw", "--http0.9", "--max-time", "20", "-X", method, f"{self.base_url}{endpoint}",
               "-b", self.cookie_file, "-c", self.cookie_file, "-D", hdr_file,
               "-w", "\n__HTTP__%{http_code}"]
        if referer is not None:
            cmd += ["-H", f"Referer: {self.base_url}{referer}"]
        cmd += ["-H", "DNT: 1"]
        if self.ua:
            cmd += ["-A", self.ua]
        if self.xhr:
            cmd += ["-H", "X-Requested-With: XMLHttpRequest"]
        for h in self.extra_headers:
            cmd += ["-H", h]
        if self.http10:
            cmd.append("--http1.0")
        if method == "POST":
            cmd += ["-H", "Accept: */*",
                    "-H", "Accept-Language: es-ES,es;q=0.9,en;q=0.8",
                    "-H", "Expect:",   # evita 'Expect: 100-continue', que rompe el httpd del router
                    "-H", f"Origin: {self.base_url}",
                    "-H", "Content-Type: text/plain"]
            if body:
                cmd += ["--data-raw", body]
        if with_token and self.token:
            cmd += ["-H", f"TokenID: {self.token}"]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.last_headers = Path(hdr_file).read_text(errors="ignore").strip() if os.path.exists(hdr_file) else ""
        if os.path.exists(hdr_file):
            os.remove(hdr_file)
        if res.returncode != 0:
            if res.returncode == 56 and "chunk" in res.stderr:
                st = re.match(r"HTTP/\S+\s+(\d+)", self.last_headers)
                status = int(st.group(1)) if st else 0
                if status >= 400:
                    # Página de error mal formada (declara 'chunked' sin serlo): no tiene sentido repetir la petición
                    inv = (" El router invalidó la sesión (Set-Cookie: JSESSIONID=deleted)."
                           if "jsessionid=deleted" in self.last_headers.lower() else "")
                    raise GDPRError(f"[paso {self.step or '?'}] el router respondió HTTP {status} a {method} {endpoint}.{inv}")
                # El router declara 'chunked' pero el cuerpo no cumple el formato y curl aborta.
                # Se repite la petición leyendo la respuesta directamente por socket (más tolerante).
                dbg("curl no puede leer el 'chunked' del router; se reintenta por socket", res.stderr.strip())
                return self._socket_request(method, endpoint, body, referer, with_token)
            raise GDPRError(f"[paso {self.step or '?'}] {method} {endpoint}: {res.stderr.strip() or 'curl código ' + str(res.returncode)}")
        text, _, code = res.stdout.rpartition("\n__HTTP__")
        text = dechunk(text)
        dbg(f"{method} {endpoint} -> HTTP {code}", text)
        dbg(f"cabeceras de respuesta {method} {endpoint}", self.last_headers)
        return code, text

    # ---------- criptografía (igual que tu script) ----------
    def _jar_put(self, name, value):
        """Escribe una cookie en el archivo de cookies de curl."""
        host = urlparse(self.base_url).hostname
        with open(self.cookie_file, "a") as f:
            f.write(f"#HttpOnly_{host}\tFALSE\t/\tFALSE\t0\t{name}\t{value}\n")

    def attach_session(self, cookie, aes, seq, hash_hex, rsa):
        """
        Usa una sesión YA abierta en el navegador (sin hacer login): cookie + datos de localStorage.
        Sirve para comprobar si mi forma de armar y firmar las peticiones es válida para el router.
        """
        m = re.search(r"key=(\d{16})&iv=(\d{16})", aes or "")
        r = re.search(r"nn=([0-9A-Fa-f]+)&ee=([0-9A-Fa-f]+)", rsa or "")
        if not m or not r or not str(seq).strip().isdigit() or not hash_hex:
            raise GDPRError("Faltan o son inválidos --attach-aes/--attach-seq/--attach-hash/--attach-rsa "
                            "(copia los valores de localStorage: encryptorAES, encryptorSeq, encryptorHash, encryptorRsa)")
        self.aes_key_str, self.aes_iv_str = m.group(1).encode(), m.group(2).encode()
        self.nn, self.ee = int(r.group(1), 16), int(r.group(2), 16)
        self.seq = int(str(seq).strip())
        self.pwd_hash = hash_hex.strip()
        name, value = cookie.split("=", 1) if "=" in cookie else ("JSESSIONID", cookie)
        self.extra_cookies[name.strip()] = value.strip()
        self._jar_put(name.strip(), value.strip())
        self.logged_in = False            # no se cierra una sesión que es del navegador
        dbg("Sesión del navegador adoptada", f"seq={self.seq}  nn[:8]={format(self.nn, 'X')[:8]}  h[:6]={self.pwd_hash[:6]}")

    def _get_rsa_params(self):
        if self.params_via == "cgi8":
            # Igual que el navegador: POST /cgi?8 con el objeto /cgi/getParm
            _, text = self._curl("POST", "/cgi?8", body="[/cgi/getParm#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n", referer="/")
            if "ee=" not in text:
                _, text = self._curl("POST", "/cgi/getParm")
        else:
            _, text = self._curl("POST", "/cgi/getParm")
        try:
            self.ee = int(re.search(r'ee="([0-9a-fA-F]+)"', text).group(1), 16)
            self.nn = int(re.search(r'nn="([0-9a-fA-F]+)"', text).group(1), 16)
            self.seq = int(re.search(r'seq="(\d+)"', text).group(1))
        except AttributeError:
            raise GDPRError("PASO 1 (getParm): la respuesta no trae ee/nn/seq. "
                            f"Respuesta: {text[:200]!r}")
        dbg("Parámetros RSA y seq del router", f"seq={self.seq}  nn[:8]={format(self.nn, 'X')[:8]}  bits={self.nn.bit_length()}")

    def _rsa_encrypt(self, plaintext):
        cipher = PKCS1_v1_5.new(RSA.construct((self.nn, self.ee)))
        # tamaño de bloque según la clave (clave de 512 bits -> 53 bytes)
        chunk = (self.nn.bit_length() + 7) // 8 - 11
        raw = plaintext.encode()
        return "".join(cipher.encrypt(raw[i:i + chunk]).hex() for i in range(0, len(raw), chunk))

    def _aes_encrypt(self, plaintext):
        cipher = AES.new(self.aes_key_str, AES.MODE_CBC, self.aes_iv_str)
        return base64.b64encode(cipher.encrypt(pad(plaintext.encode(), AES.block_size))).decode()

    def _aes_decrypt(self, b64_ciphertext):
        cipher = AES.new(self.aes_key_str, AES.MODE_CBC, self.aes_iv_str)
        return unpad(cipher.decrypt(base64.b64decode(b64_ciphertext.strip())), AES.block_size).decode(errors="ignore")

    def _send_gdpr(self, payload, is_login=False, referer="__main__", endpoint="/cgi_gdpr"):
        if referer == "__main__":
            referer = self.referer_main
        enc = self._aes_encrypt(payload)
        seq_val = self.seq + len(enc)
        dbg("Firma", f"{'login' if is_login else 'petición'}: s={seq_val} = seq {self.seq} + largo del dato {len(enc)};  "
                     f"h[:6]={self.pwd_hash[:6]}")
        if is_login:
            sign_plain = f"key={self.aes_key_str.decode()}&iv={self.aes_iv_str.decode()}&h={self.pwd_hash}&s={seq_val}"
        else:
            sign_plain = f"h={self.pwd_hash}&s={seq_val}"
        body = f"sign={self._rsa_encrypt(sign_plain)}\r\ndata={enc}\r\n"
        code, raw = self._curl("POST", endpoint, body=body, referer=referer, with_token=not is_login)
        try:
            try:
                out = self._aes_decrypt(raw)
            except Exception:
                out = self._aes_decrypt(find_base64(raw))
        except Exception:
            # No es una respuesta cifrada: casi siempre una página de error / sesión no válida
            ctype = re.search(r"(?im)^content-type:\s*(.*)$", self.last_headers)
            cookies = ",".join(self.cookie_names()) or "ninguna"
            raise GDPRError(f"[paso {self.step or '?'}] respuesta NO cifrada (HTTP {code}, {ctype.group(1).strip() if ctype else 'sin content-type'}; "
                            f"cookies guardadas: {cookies}). {html_summary(raw)}")
        dbg("Respuesta descifrada", out)
        return out

    # ---------- pasos ----------
    def login(self):
        if self.preload:
            self.step = "0a página de login (GET /)"
            try:
                self._curl("GET", "/", referer=None)
                self.step = "0b llamada de información de la página de login"
                self._curl("POST", "/cgi?1&1&1&1&8", body=INFO_BODY, referer="/")
            except GDPRError as e:
                dbg("La precarga de la página de login falló; se continúa", e)
        self.step = "1 clave RSA"
        self._get_rsa_params()
        payload = ("8\r\n[/cgi/login#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\n"
                   f"username={self.login_user}\r\npassword={self.password}\r\n")
        self.step = "2 login"
        try:
            res = self._send_gdpr(payload, is_login=True, referer="/")
        except GDPRError as e:
            if "HTTP 500" in str(e):
                raise GDPRError(str(e) + "  >> El router respondió 500 al iniciar sesión. Suele deberse a sesiones abiertas o "
                                "atascadas (cierra la web del router en el navegador, no uses --probe repetidamente) "
                                "o a que el AP está saturado: reinícialo o espera ~10 minutos y prueba una sola vez.")
            raise
        if "$.ret=0" not in res:
            raise GDPRError(f"PASO 2 (login): el router rechazó el inicio de sesión: {res[:200]!r}")
        self.logged_in = True
        for endpoint, text in self.after_login:
            self.step = f"2b petición posterior al login ({endpoint})"
            out = self._send_gdpr(text, referer="/", endpoint=endpoint)
            dbg("Respuesta a la petición posterior al login", out)
        dbg("Cookies guardadas tras el login (solo nombres)", ", ".join(self.cookie_names()) or "(ninguna)")
        dbg("Cabeceras de la respuesta de login", self.last_headers)
        if self.info:
            self.step = "3 llamada previa cgi?1&1&1&1&8"
            try:
                _, self.session_info = self._curl("POST", "/cgi?1&1&1&1&8", body=INFO_BODY, referer="/")
            except GDPRError as e:
                dbg("Llamada previa (cgi?1&1&1&1&8) falló; se continúa", e)
        if self.menu:
            self.step = "3b lectura cifrada de idiomas"
            self._send_gdpr(LANG_QUERY, referer="/")
            self.step = "3c llamada previa con Referer MenuRpm.htm"
            try:
                self._curl("POST", "/cgi?1&1&1&1&8", body=INFO_BODY, referer="/MenuRpm.htm")
                self.step = "3d carga de /frame/menu.htm"
                self._curl("GET", f"/frame/menu.htm?_={int(time.time() * 1000)}", referer="/MenuRpm.htm")
            except GDPRError as e:
                dbg("Carga del menú falló; se continúa", e)
        if self.page:
            self.step = "4 carga de mainFrame / wlStats"
            for ep, ref in (("/mainFrame.htm", "/"), (f"/main/wlStats.htm?_={int(time.time() * 1000)}", "/mainFrame.htm")):
                try:
                    self._curl("GET", ep, referer=ref)
                except GDPRError as e:
                    dbg(f"GET {ep} falló; se continúa", e)
        if self.root:
            _, page = self._curl("GET", "/", referer="/")
            m = re.search(r'token\s*=\s*["\']([^"\']+)["\']', page, re.IGNORECASE)
            if m:
                self.token = m.group(1)
            dbg("Token de sesión", self.token or "(no se encontró; se envía sin TokenID)")
        return res

    @staticmethod
    def _parse_blocks(text):
        """Respuesta '[a,b,c,d,e,f]n' + líneas 'clave=valor'  ->  [(stack, {clave: valor}), ...]"""
        blocks, cur = [], None
        for line in text.splitlines():
            line = line.strip()
            m = re.match(r"^\[(\d+(?:,\d+){5})\]\d+$", line)
            if m:
                cur = (m.group(1), {})
                blocks.append(cur)
            elif line.startswith("[error]"):
                cur = None
            elif cur is not None and "=" in line:
                k, _, v = line.partition("=")
                cur[1][k.strip()] = v.strip()
        return blocks

    def _parse_clients(self, text, ssid="", radio=""):
        clients = {}
        for _stack, attrs in self._parse_blocks(text):
            low = {k.lower(): v for k, v in attrs.items()}
            mac = low.get("associateddevicemacaddress", "")
            if not re.fullmatch(r"[0-9A-Fa-f:]{17}", mac):
                continue
            # En este firmware X_TP_HostName trae el nombre de la interfaz ('wlan0'), no el del equipo
            name = low.get("x_tp_hostname", "").strip()
            if re.fullmatch(r"wlan\d+", name, re.IGNORECASE) or name in ("", "--", "*", "unknown"):
                name = ""
            def num(key):
                return int(low[key]) if low.get(key, "").isdigit() else 0
            clients[mac.upper()] = {"mac": mac.upper(), "hostname": name, "ssid": ssid, "radio": radio,
                                    "rx_packets": num("x_tp_totalpacketsreceived"),
                                    "tx_packets": num("x_tp_totalpacketssent")}
        return list(clients.values())

    def get_wifi_clients(self):
        wlan_payload = "5\r\n[LAN_WLAN#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\nname\r\nSSID\r\n"
        wlan = None
        for attempt in (1, 2):
            self.step = f"5 lista de redes WiFi (intento {attempt})"
            try:
                wlan = self._send_gdpr(wlan_payload)
                break
            except GDPRError as e:
                if attempt == 2 or "HTTP 500" not in str(e):
                    raise
                dbg("Paso 5 devolvió HTTP 500; se reintenta tras pausa", e)
                time.sleep(2.5)

        nets = [(st, a) for st, a in self._parse_blocks(wlan or "") if any(k.lower() == "ssid" for k in a)]
        if not nets:
            nets = [("1,1,0,0,0,0", {})]
        dbg("Redes WiFi encontradas", [(st, a.get("name", ""), a.get("SSID", "")) for st, a in nets])

        found = {}
        for attempt in (1, 2):
            for stack, net in nets:
                # Paso 6: pedir al AP que refresque la lista de asociados (ACT_OP = 7)
                self.step = f"6 refrescar asociados (red {stack})"
                try:
                    self._send_gdpr(f"7\r\n[ACT_OP_WLAN_UPDATE_ASSOC#{stack}#0,0,0,0,0,0]0,0\r\n")
                    time.sleep(1.0)
                except GDPRError as e:
                    dbg(f"Refresco ACT 7 omitido en red {stack}", e)

                # Paso 7: leer los clientes de esa red. ACT_GL (5) y, si no trae nada, ACT_GS (6).
                attrs = ("AssociatedDeviceMACAddress\r\nX_TP_TotalPacketsSent\r\n"
                         "X_TP_TotalPacketsReceived\r\nX_TP_HostName\r\n")
                for act in (5, 6):
                    self.step = f"7 leer clientes (red {stack}, ACT {act})"
                    try:
                        resp = self._send_gdpr(f"{act}\r\n[LAN_WLAN_ASSOC_DEV#0,0,0,0,0,0#{stack}]0,4\r\n{attrs}")
                    except GDPRError as e:
                        dbg(f"Lectura ACT {act} falló en red {stack}", e)
                        continue
                    got = self._parse_clients(resp, net.get("SSID", ""), net.get("name", ""))
                    dbg(f"Clientes con ACT {act} (red {stack} {net.get('SSID', '')})", [c['mac'] for c in got])
                    if got:
                        for c in got:
                            found[c["mac"]] = c
                        break
            if found:
                break
            dbg("No se vio ningún cliente; se reintenta tras una pausa")
            time.sleep(2.0)
        return list(found.values())

    def logout(self):
        """Cierra la sesión del router y comprueba que lo aceptó."""
        if self.logout_done:
            return self.logout_ok
        self.logout_done = True
        try:
            if self.logged_in:
                self.logged_in = False
                self.step = "8 cierre de sesión"
                payload = self.logout_payload or "8\r\n[/cgi/logout#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n"
                try:
                    res = self._send_gdpr(payload)
                    self.logout_ok = "$.ret=0" in res or re.search(r"\[error\]0\s*$", res.strip()) is not None
                    self.logout_reply = res.strip()[:200]
                    dbg("Respuesta al cerrar sesión", res)
                except GDPRError as e:
                    msg = str(e)
                    if "HTTP 200" in msg and "[error]0" in msg:
                        self.logout_ok = True
                        self.logout_reply = "[error]0 (texto plano)"
                    else:
                        self.logout_ok = False
                        self.logout_reply = msg[:200]
                    dbg("El cierre de sesión devolvió error/aviso", e)
                except Exception as e:
                    self.logout_ok = False
                    self.logout_reply = str(e)[:200]
                    dbg("El cierre de sesión falló", e)
        finally:
            self._close_conn()
            if os.path.exists(self.cookie_file):
                os.remove(self.cookie_file)
        return self.logout_ok


def probe(url, password, extra_headers):
    """UN solo login; prueba la lectura de clientes con variantes dentro de la misma sesión."""
    c = TPLinkGDPRCurlClient(url, password, headers=extra_headers)
    try:
        c.login()
        print(f"{'variante (misma sesión)':44} resultado")
        for referer in ["/mainFrame.htm", "/"]:
            for xhr in [False, True]:
                c.referer_main, c.xhr = referer, xhr
                label = f"referer={referer}  XHR={'sí' if xhr else 'no'}"
                try:
                    res = f"OK ({len(c.get_wifi_clients())} clientes WiFi)"
                except GDPRError as e:
                    res = "FALLO: " + str(e).replace("\n", " ")[:260]
                print(f"{label:44} {res}", flush=True)
                time.sleep(1)
    finally:
        c.logout()


def main():
    global DEBUG
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.ini")
    ap.add_argument("--debug", action="store_true", help="muestra cada paso y las respuestas crudas (en stderr)")
    ap.add_argument("--json", action="store_true", help="salida JSON para NetMap")
    ap.add_argument("--probe", action="store_true", help="prueba combinaciones y dice cuál funciona")
    ap.add_argument("--referer", default="/mainFrame.htm", help="Referer de las consultas ('none' para omitirlo)")
    ap.add_argument("--root", action="store_true", help="pedir GET / después del login")
    ap.add_argument("--http10", action="store_true", help="usar HTTP/1.0")
    ap.add_argument("--xhr", action="store_true", help="enviar X-Requested-With: XMLHttpRequest")
    ap.add_argument("--keepalive", action="store_true", help="usar una única conexión TCP persistente (como el navegador)")
    ap.add_argument("--pause", type=float, default=0.0, metavar="SEG", help="segundos de espera entre peticiones")
    ap.add_argument("--login-user", default="admin", metavar="NOMBRE",
                    help="usuario que se envía en el login (por defecto admin; prueba Admin)")
    ap.add_argument("--hash-user", default="admin", metavar="NOMBRE",
                    help="texto que se antepone a la contraseña para el hash h (por defecto admin)")
    ap.add_argument("--no-preload", action="store_true", help="no imitar la carga de la página de login antes del login")
    ap.add_argument("--with-menu", action="store_true", help="replicar la lectura cifrada de idiomas y el menú")
    ap.add_argument("--no-menu", action="store_true", help="(compatibilidad) ya omitido por defecto")
    ap.add_argument("--no-page", action="store_true", help="no cargar mainFrame.htm / wlStats.htm antes de consultar")
    ap.add_argument("--after-login-payload", action="append", default=[], metavar="TEXTO",
                    help=r"texto plano de una petición cifrada a enviar justo tras el login (use \r\n; se puede repetir)")
    ap.add_argument("--after-login-url", default="/cgi_gdpr", metavar="RUTA",
                    help="ruta de esas peticiones, por defecto /cgi_gdpr (p. ej. '/cgi_gdpr?1&1&1&1&8' si el navegador la usa)")
    ap.add_argument("--logout-payload", metavar="TEXTO",
                    help=r"texto plano del cierre de sesión que envía el navegador (use \r\n para los saltos de línea)")
    ap.add_argument("--attach-cookie", metavar="JSESSIONID", help="usar la sesión abierta en el navegador (valor de la cookie)")
    ap.add_argument("--attach-aes", metavar="'key=..&iv=..'", help="localStorage encryptorAES")
    ap.add_argument("--attach-seq", metavar="N", help="localStorage encryptorSeq")
    ap.add_argument("--attach-hash", metavar="HEX", help="localStorage encryptorHash")
    ap.add_argument("--attach-rsa", metavar="'nn=..&ee=..'", help="localStorage encryptorRsa")
    ap.add_argument("--no-logout", action="store_true", help="no enviar el cierre de sesión (la sesión caduca sola)")
    ap.add_argument("--no-info", action="store_true", help="no hacer la llamada previa 'cgi?1&1&1&1&8'")
    ap.add_argument("--params", choices=["cgi8", "getParm"], default="cgi8", help="cómo pedir la clave RSA")
    ap.add_argument("--header", action="append", default=[], metavar='"Nombre: valor"',
                    help="cabecera adicional (se puede repetir), p. ej. la que veas en el navegador")
    args = ap.parse_args()
    DEBUG = args.debug

    client = None
    try:
        url, password = load_config(args.config)
        if args.probe:
            probe(url, password, args.header)
            return 0
        use_menu = args.with_menu and not args.no_menu
        client = TPLinkGDPRCurlClient(url, password, referer=None if args.referer == "none" else args.referer,
                                      root=args.root, http10=args.http10, xhr=args.xhr,
                                      headers=args.header, info=not args.no_info, params_via=args.params,
                                      page=not args.no_page, menu=use_menu,
                                      keepalive=args.keepalive, pause=args.pause, preload=not args.no_preload,
                                      login_user=args.login_user, hash_user=args.hash_user)
        for _t in args.after_login_payload:
            client.after_login.append((args.after_login_url, _t.encode().decode("unicode_escape")))
        if args.logout_payload:
            client.logout_payload = args.logout_payload.encode().decode("unicode_escape")
        if args.attach_cookie:
            client.attach_session(args.attach_cookie, args.attach_aes, args.attach_seq, args.attach_hash, args.attach_rsa)
        else:
            client.login()
        if args.no_logout:
            client.logged_in = False          # logout() solo limpiará los archivos temporales
        clients = client.get_wifi_clients()
        client.logout()
        if args.json:
            print(json.dumps({"ok": True, "clients": clients, "logout_ok": client.logout_ok,
                              "logout_reply": client.logout_reply}))
        else:
            print(f"Dispositivos conectados al Wi-Fi ({len(clients)}):")
            for c in clients:
                print(f"  - {c['mac']}  {c['hostname'] or '-':<24} RX {c['rx_packets']}  TX {c['tx_packets']}")
            if client.logout_ok is False:
                print("AVISO: el router no confirmó el cierre de sesión (respondió: "
                      f"{client.logout_reply!r}). Si se repite, quedan sesiones sin cerrar y el AP puede acabar "
                      "respondiendo 500.", file=sys.stderr)
        return 0
    except GDPRError as e:
        if args.json:
            print(json.dumps({"ok": False, "error": str(e)}))
        else:
            print("ERROR:", e, file=sys.stderr)
        return 1
    finally:
        if client:
            client.logout()


if __name__ == "__main__":
    sys.exit(main())