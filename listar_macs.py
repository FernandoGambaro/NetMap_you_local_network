import base64
import configparser
import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad


def load_config(filename="config.ini"):
    config_path = Path(__file__).resolve().parent / filename
    if not config_path.exists():
        print(f"Error: No se encontró el archivo de configuración en {config_path}")
        sys.exit(1)

    config = configparser.ConfigParser()
    config.read(config_path, encoding="utf-8")

    try:
        url = config["router"]["url"].strip()
        password = config["router"]["password"].strip()
        return url, password
    except KeyError as e:
        print(f"Error: Falta la clave {e} dentro de la sección [router] en {filename}")
        sys.exit(1)


class TPLinkGDPRCurlClient:
    def __init__(self, base_url, password):
        self.base_url = base_url.rstrip("/")
        self.password = password
        self.cookie_file = tempfile.NamedTemporaryFile(delete=False).name
        self.aes_key_str = "".join(str(b % 10) for b in os.urandom(16)).encode()
        self.aes_iv_str = "".join(str(b % 10) for b in os.urandom(16)).encode()
        self.nn = None
        self.ee = None
        self.seq = None
        self.pwd_hash = hashlib.md5(f"admin{password}".encode()).hexdigest()

    def _curl_get(self, endpoint: str, referer: str = "/") -> str:
        cmd = [
            "curl", "-s", "-X", "GET",
            f"{self.base_url}{endpoint}",
            "-H", f"Referer: {self.base_url}{referer}",
            "-b", self.cookie_file,
            "-c", self.cookie_file,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return res.stdout

    def _curl_post(self, endpoint: str, body: str = "", referer: str = "/") -> str:
        cmd = [
            "curl", "-s", "-X", "POST",
            f"{self.base_url}{endpoint}",
            "-H", "Accept: */*",
            "-H", "Expect:",  # CRÍTICO: Evita que curl envíe Expect: 100-continue y rompa el httpd del router
            "-H", f"Origin: {self.base_url}",
            "-H", f"Referer: {self.base_url}{referer}",
            "-H", "Content-Type: text/plain",
            "-b", self.cookie_file,
            "-c", self.cookie_file,
        ]
        if body:
            cmd.extend(["--data-raw", body])
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return res.stdout

    def _get_rsa_params(self):
        text = self._curl_post("/cgi/getParm")
        self.ee = int(re.search(r'ee="([0-9a-fA-F]+)"', text).group(1), 16)
        self.nn = int(re.search(r'nn="([0-9a-fA-F]+)"', text).group(1), 16)
        self.seq = int(re.search(r'seq="(\d+)"', text).group(1))

    def _rsa_encrypt(self, plaintext: str) -> str:
        rsa_key = RSA.construct((self.nn, self.ee))
        cipher = PKCS1_v1_5.new(rsa_key)
        chunk_size = 53
        encrypted_hex = ""
        raw = plaintext.encode()
        for i in range(0, len(raw), chunk_size):
            encrypted_hex += cipher.encrypt(raw[i:i + chunk_size]).hex()
        return encrypted_hex

    def _aes_encrypt(self, plaintext: str) -> str:
        cipher = AES.new(self.aes_key_str, AES.MODE_CBC, self.aes_iv_str)
        ct = cipher.encrypt(pad(plaintext.encode(), AES.block_size))
        return base64.b64encode(ct).decode()

    def _aes_decrypt(self, b64_ciphertext: str) -> str:
        cipher = AES.new(self.aes_key_str, AES.MODE_CBC, self.aes_iv_str)
        pt = unpad(cipher.decrypt(base64.b64decode(b64_ciphertext.strip())), AES.block_size)
        return pt.decode(errors="ignore")

    def _send_gdpr(self, payload: str, is_login: bool = False, referer: str = "/mainFrame.htm") -> str:
        encrypted_data = self._aes_encrypt(payload)
        seq_val = self.seq + len(encrypted_data)

        if is_login:
            sign_plain = (
                f"key={self.aes_key_str.decode()}&iv={self.aes_iv_str.decode()}"
                f"&h={self.pwd_hash}&s={seq_val}"
            )
        else:
            sign_plain = f"h={self.pwd_hash}&s={seq_val}"

        sign_hex = self._rsa_encrypt(sign_plain)
        body = f"sign={sign_hex}\r\ndata={encrypted_data}\r\n"

        raw_resp = self._curl_post("/cgi_gdpr", body=body, referer=referer)
        return self._aes_decrypt(raw_resp)

    def login(self):
        self._get_rsa_params()
        login_payload = (
            f"8\r\n[/cgi/login#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\n"
            f"username=admin\r\npassword={self.password}\r\n"
        )
        res = self._send_gdpr(login_payload, is_login=True, referer="/")
        self._curl_get("/", referer="/")
        return res

    def get_wifi_clients(self):
        # Paso 1: ACT_GL (5) sobre LAN_WLAN para descubrir el __stack real
        wlan_query = "5\r\n[LAN_WLAN#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\nname\r\nSSID\r\n"
        wlan_resp = self._send_gdpr(wlan_query)
        stack_match = re.search(r"\[(\d+,\d+,\d+,\d+,\d+,\d+)\]", wlan_resp)
        wlan_stack = stack_match.group(1) if stack_match else "1,0,0,0,0,0"

        # Paso 2: ACT_OP (7) ACT_OP_WLAN_UPDATE_ASSOC
        update_query = f"7\r\n[ACT_OP_WLAN_UPDATE_ASSOC#{wlan_stack}#0,0,0,0,0,0]0,0\r\n"
        self._send_gdpr(update_query)

        # Paso 3: ACT_GS (6) sobre LAN_WLAN_ASSOC_DEV
        assoc_query = (
            f"6\r\n"
            f"[LAN_WLAN_ASSOC_DEV#0,0,0,0,0,0#{wlan_stack}]0,4\r\n"
            f"AssociatedDeviceMACAddress\r\n"
            f"X_TP_TotalPacketsSent\r\n"
            f"X_TP_TotalPacketsReceived\r\n"
            f"X_TP_HostName\r\n"
        )
        decrypted = self._send_gdpr(assoc_query)

        clients = []
        blocks = re.split(r"\[\d+,\d+,\d+,\d+,\d+,\d+\]\d+", decrypted)
        for block in blocks:
            mac_m = re.search(r"associatedDeviceMACAddress=([0-9A-Fa-f:]{17})", block, re.IGNORECASE)
            if mac_m:
                rx_m = re.search(r"X_TP_TotalPacketsReceived=(\d+)", block)
                tx_m = re.search(r"X_TP_TotalPacketsSent=(\d+)", block)
                clients.append({
                    "mac": mac_m.group(1).upper(),
                    "rx_packets": int(rx_m.group(1)) if rx_m else 0,
                    "tx_packets": int(tx_m.group(1)) if tx_m else 0,
                })

        return clients, decrypted

    def logout(self):
        try:
            self._send_gdpr("8\r\n[/cgi/logout#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n")
        except Exception:
            pass
        finally:
            if os.path.exists(self.cookie_file):
                os.remove(self.cookie_file)


if __name__ == "__main__":
    router_url, password = load_config()
    client = TPLinkGDPRCurlClient(router_url, password)
    try:
        login_resp = client.login()
        if "$.ret=0" not in login_resp:
            print("Error al iniciar sesión:", login_resp)
            sys.exit(1)

        clients, raw_data = client.get_wifi_clients()
        print(f"Dispositivos conectados al Wi-Fi ({len(clients)}):")
        for c in clients:
            print(f"  - MAC: {c['mac']} | RX: {c['rx_packets']} pkts | TX: {c['tx_packets']} pkts")
    finally:
        client.logout()
