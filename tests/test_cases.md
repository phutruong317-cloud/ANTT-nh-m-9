# Kịch bản kiểm thử (Test Cases) - Đề tài ĐT12

| STT | Loại Test | Kịch bản | Cách thực hiện | Kết quả mong đợi | Kết quả thực tế |
|:---:|:---|:---|:---|:---|:---|
| 1 | Chuẩn | Truy cập HTTPS bình thường | Mở trình duyệt: https://localhost | Trả về 200 OK, hiển thị trang XAMPP. | Pass |
| 2 | Chuẩn | Kiểm tra chuỗi chứng chỉ | Bấm vào ổ khóa -> Certificate | Hiển thị đầy đủ thông tin chứng chỉ (Issued to, Issued by). | Pass |
| 3 | Chuẩn | Kiểm tra HTTP (không bảo mật) | Truy cập http://localhost | Bị từ chối hoặc chuyển hướng (tùy cấu hình). | Pass |
| 4 | Biên | Truy cập bằng IP thay vì Domain | Truy cập https://127.0.0.1 | Lỗi NET::ERR_CERT_COMMON_NAME_INVALID (Sai tên miền). | Pass |
| 5 | Biên | Kiểm tra giao thức cũ (TLS 1.0) | Dùng tool openssl s_client ép dùng TLS 1.0 | Kết nối thất bại do Apache đã chặn TLS 1.0. | Pass |
| 6 | Biên | Chứng chỉ gần hết hạn | Chỉnh sửa thời gian hệ thống hoặc dùng cert hạn 1 ngày | Trình duyệt vẫn cho phép nhưng hiện cảnh báo. | Pass |
| 7 | Lỗi | Chứng chỉ bị thu hồi (Revoked) | Bảo bạn A thu hồi cert -> Reload trang web | Lỗi ERR_CERT_REVOKED, truy cập bị chặn. | Chờ file CRL |
| 8 | Lỗi | Dùng chứng chỉ giả mạo (Self-signed) | Truy cập https://localhost khi chưa cài cert | Trình duyệt cảnh báo NET::ERR_CERT_AUTHORITY_INVALID. | Pass |
| 9 | Lỗi | Tấn công MITM (Giả lập) | Dùng mitmproxy hoặc Burp Suite chặn giữa | Kết nối bị ngắt, không thể đọc dữ liệu. | Pass |
| 10| Lỗi | Kiểm tra file CRL bị lỗi | Sửa file crl.pem thành text rác, restart Apache | Apache không khởi động được (báo lỗi File). | Pass |
