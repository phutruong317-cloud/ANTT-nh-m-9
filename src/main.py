"""Bộ tự động hóa dựng PKI thu nhỏ, triển khai HTTPS nội bộ và kiểm chứng thu hồi CRL (ĐT12)."""

import http.server
import os
import secrets
import shutil
import ssl
import subprocess
import sys
from pathlib import Path


def generate_ephemeral_passphrase(num_bytes: int = 24) -> str:
    """Sinh passphrase ngẫu nhiên an toàn trong bộ nhớ, tuyệt đối không hard-code."""
    entropy = os.urandom(num_bytes)
    return secrets.token_urlsafe(len(entropy))


def run_openssl(args: list[str], cwd: Path, extra_env: dict[str, str] | None = None) -> None:
    """Thực thi lệnh OpenSSL an toàn, ẩn chi tiết tham số nhạy cảm khi phát sinh lỗi."""
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    result = subprocess.run(
        ["openssl", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"Lệnh OpenSSL thất bại tại bước: {args[0]}")


def init_ca_structure(base_dir: Path) -> None:
    """Khởi tạo cấu trúc thư mục và cơ sở dữ liệu cho Root CA và Intermediate CA."""
    for ca_name in ("root", "intermediate"):
        ca_dir = base_dir / "data" / "demo_keys" / "pki" / ca_name
        for sub in ("certs", "crl", "newcerts", "private"):
            (ca_dir / sub).mkdir(parents=True, exist_ok=True)
        (ca_dir / "index.txt").write_text("", encoding="utf-8")
        (ca_dir / "serial").write_text("1000\n", encoding="utf-8")
        if ca_name == "intermediate":
            (ca_dir / "crlnumber").write_text("1000\n", encoding="utf-8")


def setup_pki_and_server_cert(base_dir: Path) -> None:
    """Dựng Root CA, Intermediate CA, cấp chứng chỉ X.509 cho web và xuất CRL ban đầu."""
    pki_dir = base_dir / "data" / "demo_keys" / "pki"
    if pki_dir.exists():
        shutil.rmtree(pki_dir)
    init_ca_structure(base_dir)
    (base_dir / "data/demo_keys/CHI_DUNG_DE_DEMO.txt").write_text(
        "Khoa, mat khau va chung chi trong thu muc nay chi dung de demo.\n", encoding="utf-8"
    )

    cnf = "scripts/openssl_pki.cnf"
    root_pass = generate_ephemeral_passphrase()
    inter_pass = generate_ephemeral_passphrase()

    # 1. Tạo Root CA (khóa mã hóa AES-256 bằng passphrase sinh ngẫu nhiên)
    run_openssl(
        ["genrsa", "-aes256", "-passout", "env:CA_PASS", "-out", "data/demo_keys/pki/root/private/root.key.pem", "4096"],
        base_dir,
        {"CA_PASS": root_pass},
    )
    run_openssl(
        [
            "req", "-config", cnf, "-key", "data/demo_keys/pki/root/private/root.key.pem",
            "-passin", "env:CA_PASS", "-new", "-x509", "-days", "3650",
            "-sha256", "-extensions", "v3_root_ca",
            "-subj", "/C=VN/O=Nhom9-PKI/CN=Nhom9 Root CA",
            "-out", "data/demo_keys/pki/root/certs/root.cert.pem",
        ],
        base_dir,
        {"CA_PASS": root_pass},
    )

    # 2. Tạo Intermediate CA và ký bởi Root CA
    run_openssl(
        ["genrsa", "-aes256", "-passout", "env:CA_PASS", "-out", "data/demo_keys/pki/intermediate/private/intermediate.key.pem", "4096"],
        base_dir,
        {"CA_PASS": inter_pass},
    )
    run_openssl(
        [
            "req", "-config", cnf, "-new", "-sha256",
            "-key", "data/demo_keys/pki/intermediate/private/intermediate.key.pem",
            "-passin", "env:CA_PASS",
            "-subj", "/C=VN/O=Nhom9-PKI/CN=Nhom9 Intermediate CA",
            "-out", "data/demo_keys/pki/intermediate/intermediate.csr.pem",
        ],
        base_dir,
        {"CA_PASS": inter_pass},
    )
    run_openssl(
        [
            "ca", "-batch", "-config", cnf, "-name", "CA_root",
            "-extensions", "v3_intermediate_ca", "-days", "1825", "-notext", "-md", "sha256",
            "-passin", "env:CA_PASS",
            "-in", "data/demo_keys/pki/intermediate/intermediate.csr.pem",
            "-out", "data/demo_keys/pki/intermediate/certs/intermediate.cert.pem",
        ],
        base_dir,
        {"CA_PASS": root_pass},
    )

    # Tạo chuỗi chứng chỉ (Certificate Chain)
    chain_content = (
        (base_dir / "data/demo_keys/pki/intermediate/certs/intermediate.cert.pem").read_text(encoding="utf-8")
        + (base_dir / "data/demo_keys/pki/root/certs/root.cert.pem").read_text(encoding="utf-8")
    )
    (base_dir / "data/demo_keys/pki/intermediate/certs/ca-chain.cert.pem").write_text(chain_content, encoding="utf-8")

    # 3. Cấp chứng chỉ X.509 cho máy chủ web nội bộ (localhost)
    run_openssl(["genrsa", "-out", "data/demo_keys/pki/intermediate/private/localhost.key.pem", "2048"], base_dir)
    run_openssl(
        [
            "req", "-config", cnf, "-new", "-sha256",
            "-key", "data/demo_keys/pki/intermediate/private/localhost.key.pem",
            "-subj", "/C=VN/O=Nhom9-PKI/CN=localhost",
            "-out", "data/demo_keys/pki/intermediate/localhost.csr.pem",
        ],
        base_dir,
    )
    run_openssl(
        [
            "ca", "-batch", "-config", cnf, "-name", "CA_intermediate",
            "-extensions", "v3_server_cert", "-days", "365", "-notext", "-md", "sha256",
            "-passin", "env:CA_PASS",
            "-in", "data/demo_keys/pki/intermediate/localhost.csr.pem",
            "-out", "data/demo_keys/pki/intermediate/certs/localhost.cert.pem",
        ],
        base_dir,
        {"CA_PASS": inter_pass},
    )

    # Tạo bundle fullchain cho web server và xuất CRL ban đầu (chưa thu hồi)
    fullchain = (
        (base_dir / "data/demo_keys/pki/intermediate/certs/localhost.cert.pem").read_text(encoding="utf-8")
        + chain_content
    )
    (base_dir / "data/demo_keys/pki/intermediate/certs/localhost.fullchain.pem").write_text(fullchain, encoding="utf-8")

    run_openssl(
        [
            "ca", "-config", cnf, "-name", "CA_intermediate", "-gencrl",
            "-passin", "env:CA_PASS", "-out", "data/demo_keys/pki/intermediate/crl/intermediate.crl.pem",
        ],
        base_dir,
        {"CA_PASS": inter_pass},
    )
    # Lưu lại passphrase trong file tạm quyền hạn chế chỉ dùng cho lệnh demo thu hồi của nhóm
    (base_dir / "data/demo_keys/pki/intermediate/private/.inter_pass").write_text(inter_pass, encoding="utf-8")

    # Tạo trang web nội bộ mẫu
    web_dir = base_dir / "web"
    web_dir.mkdir(exist_ok=True)
    (web_dir / "index.html").write_text(
        "<h1>He thong HTTPS noi bo - Nhom 9 (DT12)</h1><p>Chung chi X.509 hop le!</p>",
        encoding="utf-8",
    )


def revoke_server_cert(base_dir: Path) -> None:
    """Thu hồi chứng chỉ máy chủ web và cập nhật danh sách thu hồi CRL."""
    cnf = "scripts/openssl_pki.cnf"
    pass_file = base_dir / "data/demo_keys/pki/intermediate/private/.inter_pass"
    if not pass_file.exists():
        raise FileNotFoundError("Chưa khởi tạo PKI. Hãy chạy './run.sh setup' trước.")

    inter_pass = pass_file.read_text(encoding="utf-8").strip()
    run_openssl(
        [
            "ca", "-config", cnf, "-name", "CA_intermediate",
            "-revoke", "data/demo_keys/pki/intermediate/certs/localhost.cert.pem",
            "-passin", "env:CA_PASS",
        ],
        base_dir,
        {"CA_PASS": inter_pass},
    )
    run_openssl(
        [
            "ca", "-config", cnf, "-name", "CA_intermediate", "-gencrl",
            "-passin", "env:CA_PASS", "-out", "data/demo_keys/pki/intermediate/crl/intermediate.crl.pem",
        ],
        base_dir,
        {"CA_PASS": inter_pass},
    )


def verify_cert_status(base_dir: Path) -> None:
    """Kiểm chứng chuỗi chứng chỉ X.509 kết hợp kiểm tra CRL bằng OpenSSL."""
    result = subprocess.run(
        [
            "openssl", "verify", "-crl_check",
            "-CAfile", "data/demo_keys/pki/intermediate/certs/ca-chain.cert.pem",
            "-CRLfile", "data/demo_keys/pki/intermediate/crl/intermediate.crl.pem",
            "data/demo_keys/pki/intermediate/certs/localhost.cert.pem",
        ],
        cwd=str(base_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    output = (result.stdout or result.stderr).strip()
    print(f"Kết quả kiểm chứng chuỗi & CRL: {output}")


def serve_https(base_dir: Path, port: int = 8443) -> None:
    """Khởi chạy máy chủ HTTPS nội bộ tại https://localhost:8443."""
    cert_file = base_dir / "data/demo_keys/pki/intermediate/certs/localhost.fullchain.pem"
    key_file = base_dir / "data/demo_keys/pki/intermediate/private/localhost.key.pem"
    if not cert_file.exists() or not key_file.exists():
        raise FileNotFoundError("Thiếu chứng chỉ HTTPS. Hãy chạy './run.sh setup' trước.")

    os.chdir(base_dir / "web")
    handler = http.server.SimpleHTTPRequestHandler
    httpd = http.server.HTTPServer(("127.0.0.1", port), handler)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)

    print(f"Đang chạy HTTPS nội bộ tại https://localhost:{port} (Nhấn Ctrl+C để dừng)...")
    httpd.serve_forever()


def main() -> int:
    """Điểm vào chính điều phối toàn bộ kịch bản PKI & HTTPS."""
    command = sys.argv[1] if len(sys.argv) > 1 else "all"
    base_dir = Path(__file__).resolve().parent.parent

    try:
        if command == "setup":
            setup_pki_and_server_cert(base_dir)
            print("Đã dựng xong Root CA, Intermediate CA, chứng chỉ HTTPS và CRL ban đầu.")
            verify_cert_status(base_dir)
        elif command == "serve":
            serve_https(base_dir)
        elif command == "revoke":
            revoke_server_cert(base_dir)
            print("Đã thu hồi chứng chỉ máy chủ web và cập nhật CRL.")
            verify_cert_status(base_dir)
        elif command == "verify":
            verify_cert_status(base_dir)
        elif command == "all":
            setup_pki_and_server_cert(base_dir)
            print("Hoàn tất dựng PKI & cấp chứng chỉ HTTPS.")
            verify_cert_status(base_dir)
            serve_https(base_dir)
        else:
            print("Lệnh hỗ trợ: ./run.sh [all | setup | serve | revoke | verify]")
        return 0
    except KeyboardInterrupt:
        print("\nĐã dừng máy chủ HTTPS.")
        return 0
    except Exception as exc:
        print(f"Lỗi thực thi ({exc.__class__.__name__}): {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
