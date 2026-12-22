"""Kiểm thử ĐT12. Lưu ý: chạy test sẽ dựng lại PKI (phải import lại Root CA)."""
import os
import socket
import ssl
import subprocess
import sys
import time
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
os.environ["PYTHONUTF8"] = "1"
PKI = BASE / "data/demo_keys/pki/intermediate"
CHAIN = str(PKI / "certs/ca-chain.cert.pem")


def main_py(cmd):
    return subprocess.run([sys.executable, str(BASE / "src/main.py"), cmd],
                          capture_output=True, check=True)


def handshake(ctx, name="localhost"):
    with socket.create_connection(("127.0.0.1", 8443), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=name) as tls:
            return tls.version()


def openssl_verify():
    return subprocess.run(
        ["openssl", "verify", "-crl_check", "-CAfile", CHAIN,
         "-CRLfile", str(PKI / "crl/intermediate.crl.pem"),
         str(PKI / "certs/localhost.cert.pem")], capture_output=True).returncode


class TestPKI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        main_py("setup")
        cls.server = subprocess.Popen([sys.executable, str(BASE / "src/main.py"), "serve"],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", 8443), timeout=1).close()
                return
            except OSError:
                time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.server.terminate()
        cls.server.wait()

    def test_1_chuoi_hop_le(self):
        self.assertIn(handshake(ssl.create_default_context(cafile=CHAIN)), ("TLSv1.2", "TLSv1.3"))

    def test_2_ip_trong_san(self):
        handshake(ssl.create_default_context(cafile=CHAIN), "127.0.0.1")

    def test_3_sai_ten_mien(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            handshake(ssl.create_default_context(cafile=CHAIN), "sai.lab.local")

    def test_4_khong_tin_root_ca(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            handshake(ssl.create_default_context())

    def test_5_thu_hoi(self):
        self.assertEqual(openssl_verify(), 0)
        main_py("revoke")
        self.assertNotEqual(openssl_verify(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
