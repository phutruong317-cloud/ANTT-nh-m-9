ĐỀ TÀI ĐT12: XÂY DỰNG PKI THU NHỎ VÀ TRIỂN KHAI HTTPS NỘI BỘ
Nhóm thực hiện: Nhóm 9 (Nhom9_DT12)

1. Yêu cầu môi trường
- Windows (Git Bash) hoặc Linux/macOS
- Python 3.10+ và OpenSSL (có sẵn trong Git Bash)

2. Chạy toàn bộ hệ thống bằng 1 lệnh duy nhất
Mở Git Bash tại thư mục dự án và chạy:
  ./run.sh
Lệnh này tự động:
- Tạo Root CA, Intermediate CA (khóa RSA 4096-bit mã hóa AES-256 với passphrase sinh ngẫu nhiên an toàn).
- Cấp chứng chỉ X.509 cho máy chủ web nội bộ (localhost).
- Khởi chạy máy chủ HTTPS tại: https://localhost:8443

3. Các lệnh kiểm thử từng bước (tái tạo kết quả)
- Bước 1 - Dựng PKI và cấp chứng chỉ hợp lệ:
  ./run.sh setup
- Bước 2 - Chạy máy chủ HTTPS nội bộ để chụp ảnh chuỗi chứng chỉ & quay video trước thu hồi:
  ./run.sh serve
  (Import tệp data/demo_keys/pki/root/certs/root.cert.pem vào Trusted Root Certification Authorities của trình duyệt/Windows để thấy biểu tượng ổ khóa xanh hợp lệ, sau đó truy cập https://localhost:8443).
- Bước 3 - Thu hồi chứng chỉ bằng CRL và kiểm chứng lại:
  ./run.sh revoke
  ./run.sh verify

4. Phiên bản, đầu vào và đầu ra
- Hệ điều hành đã chạy:  Windows 11 + Git Bash
- Python : 3.13.15;  OpenSSL : 3.5.7 9 Jun 2026 (Library: OpenSSL 3.5.7 9 Jun 2026)
- Thư viện: chỉ dùng thư viện chuẩn của Python
- Đầu vào: scripts/openssl_pki.cnf
- Đầu ra: data/demo_keys/pki/ (khóa, chứng chỉ, CRL, chỉ dùng để demo), web/index.html
- Chạy bằng Python: python src/main.py
- Kiểm thử: python tests/test_pki.py
- Docker (sau khi đã chạy setup): docker compose up, mở https://localhost:8443

5. Video demo: https://drive.google.com/file/d/1sz8XTERaDLzRcCXzD31Slwx9Luj8j-04/view
