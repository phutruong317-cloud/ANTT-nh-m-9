#!/usr/bin/env bash
# ==============================================================================
# Tác giả: Võ Trọng Thủy - 3120224141
# Nhóm 09 | Đề tài: ĐT12 - Xây dựng PKI thu nhỏ và triển khai HTTPS nội bộ
# Mô tả: Tự động dựng Root CA, Intermediate CA và cấp chứng chỉ X.509 cho Web Server
# Cách dùng: bash src/init_pki.sh [domain] [so_ngay_hieu_luc]
# Ví dụ:     bash src/init_pki.sh lab.local 365
# ==============================================================================

set -euo pipefail

# Ngăn Git Bash/UCRT64 trên Windows tự chuyển chuỗi /C=VN/... thành đường dẫn ổ đĩa
export MSYS_NO_PATHCONV=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"

SERVER_DOMAIN="${1:-lab.local}"
SERVER_DAYS="${2:-365}"

DEMO_DIR="data/demo_keys"
ROOT_DIR="$DEMO_DIR/root_ca"
INTER_DIR="$DEMO_DIR/inter_ca"
SERVER_DIR="$DEMO_DIR/server"

ROOT_CNF="config/root_ca.cnf"
INTER_CNF="config/inter_ca.cnf"

on_error() {
    local line_no="$1"
    echo "[LỖI] Khởi tạo PKI thất bại tại dòng $line_no. Vui lòng kiểm tra cấu hình hoặc quyền thư mục." >&2
    exit 1
}
trap 'on_error $LINENO' ERR

check_prerequisites() {
    if ! command -v openssl >/dev/null 2>&1; then
        echo "[LỖI] Không tìm thấy OpenSSL. Vui lòng cài đặt OpenSSL trước khi chạy." >&2
        exit 1
    fi

    if [[ ! -f "$ROOT_CNF" || ! -f "$INTER_CNF" ]]; then
        echo "[LỖI] Thiếu tệp cấu hình trong thư mục config/." >&2
        exit 1
    fi

    if [[ ! "$SERVER_DOMAIN" =~ ^[a-zA-Z0-9.-]+$ ]]; then
        echo "[LỖI] Tên miền không hợp lệ: '$SERVER_DOMAIN' (chỉ chấp nhận chữ, số, dấu chấm, gạch ngang)." >&2
        exit 1
    fi

    if [[ ! "$SERVER_DAYS" =~ ^[1-9][0-9]*$ ]]; then
        echo "[LỖI] Số ngày hiệu lực phải là số nguyên dương." >&2
        exit 1
    fi
}

setup_directories() {
    echo "[1/5] Khởi tạo cấu trúc thư mục tại data/demo_keys/ ..."
    rm -rf "$DEMO_DIR"

    mkdir -p \
        "$ROOT_DIR"/{certs,crl,newcerts,private} \
        "$INTER_DIR"/{certs,crl,csr,newcerts,private} \
        "$SERVER_DIR"/{certs,csr,private}

    chmod 700 "$ROOT_DIR/private" "$INTER_DIR/private" "$SERVER_DIR/private"

    touch "$ROOT_DIR/index.txt" "$INTER_DIR/index.txt"
    echo "1000" > "$ROOT_DIR/serial"
    echo "1000" > "$ROOT_DIR/crlnumber"
    echo "1000" > "$INTER_DIR/serial"
    echo "1000" > "$INTER_DIR/crlnumber"

    # Sinh mật khẩu bảo vệ khóa CA bằng CSPRNG của OpenSSL (không hard-code)
    umask 077
    openssl rand -base64 32 > "$ROOT_DIR/private/root.pass"
    openssl rand -base64 32 > "$INTER_DIR/private/intermediate.pass"
    umask 022

    cat > "$DEMO_DIR/WARNING_DEMO_ONLY.txt" <<'EOF'
CẢNH BÁO: TOÀN BỘ KHÓA BÍ MẬT, MẬT KHẨU VÀ CHỨNG CHỈ TRONG THƯ MỤC NÀY
CHỈ DÙNG ĐỂ DEMO TRONG MÔI TRƯỜNG LAB CỦA ĐỒ ÁN ĐT12.
KHÔNG SỬ DỤNG CHO HỆ THỐNG THẬT HOẶC MÔI TRƯỜNG SẢN XUẤT.
EOF
}

create_root_ca() {
    echo "[2/5] Tạo khóa và chứng chỉ tự ký cho Root CA..."
    openssl genpkey \
        -algorithm RSA \
        -pkeyopt rsa_keygen_bits:4096 \
        -aes-256-cbc \
        -pass "file:$ROOT_DIR/private/root.pass" \
        -out "$ROOT_DIR/private/root.key.pem"
    chmod 600 "$ROOT_DIR/private/root.key.pem"

    openssl req -config "$ROOT_CNF" \
        -key "$ROOT_DIR/private/root.key.pem" \
        -passin "file:$ROOT_DIR/private/root.pass" \
        -new -x509 -days 3650 -sha256 -extensions v3_ca \
        -subj "/C=VN/ST=Da Nang/L=Lien Chieu/O=Lab PKI Demo Org/OU=Root CA/CN=Lab Demo Root CA" \
        -out "$ROOT_DIR/certs/root.cert.pem"
    chmod 644 "$ROOT_DIR/certs/root.cert.pem"
}

create_intermediate_ca() {
    echo "[3/5] Tạo Intermediate CA và ký chứng chỉ bằng Root CA..."
    openssl genpkey \
        -algorithm RSA \
        -pkeyopt rsa_keygen_bits:4096 \
        -aes-256-cbc \
        -pass "file:$INTER_DIR/private/intermediate.pass" \
        -out "$INTER_DIR/private/intermediate.key.pem"
    chmod 600 "$INTER_DIR/private/intermediate.key.pem"

    openssl req -config "$INTER_CNF" -new -sha256 \
        -key "$INTER_DIR/private/intermediate.key.pem" \
        -passin "file:$INTER_DIR/private/intermediate.pass" \
        -subj "/C=VN/ST=Da Nang/L=Lien Chieu/O=Lab PKI Demo Org/OU=Intermediate CA/CN=Lab Demo Intermediate CA" \
        -out "$INTER_DIR/csr/intermediate.csr.pem"

    openssl ca -batch -config "$ROOT_CNF" \
        -extensions v3_intermediate_ca \
        -days 1825 -notext -md sha256 \
        -passin "file:$ROOT_DIR/private/root.pass" \
        -in "$INTER_DIR/csr/intermediate.csr.pem" \
        -out "$INTER_DIR/certs/intermediate.cert.pem"
    chmod 644 "$INTER_DIR/certs/intermediate.cert.pem"

    cat "$INTER_DIR/certs/intermediate.cert.pem" \
        "$ROOT_DIR/certs/root.cert.pem" \
        > "$INTER_DIR/certs/ca-chain.cert.pem"
    chmod 644 "$INTER_DIR/certs/ca-chain.cert.pem"
}

issue_server_cert() {
    echo "[4/5] Cấp chứng chỉ X.509 cho máy chủ web ($SERVER_DOMAIN, hiệu lực $SERVER_DAYS ngày)..."
    openssl genpkey \
        -algorithm RSA \
        -pkeyopt rsa_keygen_bits:2048 \
        -out "$SERVER_DIR/private/server.key.pem"
    chmod 600 "$SERVER_DIR/private/server.key.pem"

    openssl req -config "$INTER_CNF" -new -sha256 \
        -key "$SERVER_DIR/private/server.key.pem" \
        -subj "/C=VN/ST=Da Nang/L=Lien Chieu/O=Lab PKI Demo Org/OU=Web Server/CN=$SERVER_DOMAIN" \
        -out "$SERVER_DIR/csr/server.csr.pem"

    if [[ "$SERVER_DOMAIN" == "lab.local" ]]; then
        openssl ca -batch -config "$INTER_CNF" \
            -extensions server_cert \
            -days "$SERVER_DAYS" -notext -md sha256 \
            -passin "file:$INTER_DIR/private/intermediate.pass" \
            -in "$SERVER_DIR/csr/server.csr.pem" \
            -out "$SERVER_DIR/certs/server.cert.pem"
    else
        local tmp_ext="$SERVER_DIR/server_ext.tmp"
        cat > "$tmp_ext" <<EOF
basicConstraints       = CA:FALSE
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer:always
keyUsage               = critical, digitalSignature, keyEncipherment
extendedKeyUsage       = serverAuth
crlDistributionPoints  = URI:http://ca.lab.local:8080/crl/intermediate.crl.pem
authorityInfoAccess    = OCSP;URI:http://ocsp.lab.local:8888
subjectAltName         = DNS:$SERVER_DOMAIN, DNS:localhost, IP:127.0.0.1
EOF
        openssl ca -batch -config "$INTER_CNF" \
            -extfile "$tmp_ext" \
            -days "$SERVER_DAYS" -notext -md sha256 \
            -passin "file:$INTER_DIR/private/intermediate.pass" \
            -in "$SERVER_DIR/csr/server.csr.pem" \
            -out "$SERVER_DIR/certs/server.cert.pem"
        rm -f "$tmp_ext"
    fi
    chmod 644 "$SERVER_DIR/certs/server.cert.pem"

    # Tạo fullchain (Server Cert + Intermediate CA) bàn giao cho Thành viên 2
    cat "$SERVER_DIR/certs/server.cert.pem" \
        "$INTER_DIR/certs/intermediate.cert.pem" \
        > "$SERVER_DIR/certs/fullchain.pem"
    chmod 644 "$SERVER_DIR/certs/fullchain.pem"
}

verify_pki() {
    echo "[5/5] Xác minh chuỗi chứng chỉ (Root CA -> Intermediate CA -> Server)..."
    openssl verify \
        -CAfile "$ROOT_DIR/certs/root.cert.pem" \
        "$INTER_DIR/certs/intermediate.cert.pem"

    openssl verify \
        -CAfile "$ROOT_DIR/certs/root.cert.pem" \
        -untrusted "$INTER_DIR/certs/intermediate.cert.pem" \
        "$SERVER_DIR/certs/server.cert.pem"

    echo ""
    echo "=== HOÀN TẤT KHỞI TẠO PKI THÀNH CÔNG ==="
    echo "OpenSSL version : $(openssl version)"
    echo "Root CA cert    : data/demo_keys/root_ca/certs/root.cert.pem"
    echo "Inter CA cert   : data/demo_keys/inter_ca/certs/intermediate.cert.pem"
    echo "Server fullchain: data/demo_keys/server/certs/fullchain.pem"
    echo "Server privkey  : data/demo_keys/server/private/server.key.pem"
}

main() {
    check_prerequisites
    setup_directories
    create_root_ca
    create_intermediate_ca
    issue_server_cert
    verify_pki
}

main "$@"