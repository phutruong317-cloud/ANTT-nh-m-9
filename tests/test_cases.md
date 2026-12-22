# Kịch bản kiểm thử ĐT12

Chạy: `python tests/test_pki.py` (dựng lại PKI, cổng 8443 phải trống).
Vector thử: chứng chỉ do nhóm sinh; quy tắc đối chiếu theo RFC 5280 (chuỗi, CRL) và RFC 6125 (tên miền).

| STT | Loại | Kịch bản | Kết quả mong đợi |
|:-:|:--|:--|:--|
| 1 | Chuẩn | Kết nối localhost, tin Root CA của nhóm | Bắt tay TLS 1.2/1.3 thành công |
| 2 | Biên | Kết nối bằng IP 127.0.0.1 (có trong SAN) | Thành công |
| 3 | Lỗi | Tên miền không có trong SAN | Từ chối chứng chỉ |
| 4 | Lỗi | Máy khách không tin Root CA | Từ chối chứng chỉ |
| 5 | Lỗi | Thu hồi chứng chỉ, kiểm tra bằng CRL | Trước: hợp lệ; sau: bị từ chối |
