# CodeFreeze Lab

## Tóm tắt vụ việc

CodeFreeze là bài lab DFIR mô phỏng một vụ xâm nhập máy trạm Windows của lập trình viên. Dấu hiệu ban đầu là thao tác commit mất nhiều thời gian hơn bình thường. Tôi đối chiếu lịch sử trình duyệt, Windows Event Logs, Registry và Git artifacts để dựng lại timeline.

## Initial Access

Kịch bản bắt đầu từ một cuộc họp, nơi một người tự xưng là kiểm toán viên đưa cho nạn nhân một lệnh dưới danh nghĩa kiểm tra môi trường phát triển. Lịch sử trình duyệt giúp xác định mốc cuộc họp. Lịch sử lệnh cho thấy máy sau đó khởi chạy PowerShell với nội dung được mã hóa.

## Discovery và Privilege Escalation

Windows Security log ghi nhận một tiến trình truy vấn hàng loạt nhóm bảo mật cục bộ. Timeline hệ thống tệp và Registry cũng cho thấy một DLL đáng ngờ được tham chiếu trong cấu hình của một dịch vụ Windows. Dấu vết Registry xác định được cấu hình tại thời điểm thu thập artefact.

## Persistence và Exfiltration

Tôi tìm thấy dấu vết một Git hook trong môi trường phát triển. Phân tích artefact cho thấy hook có thể kích hoạt quá trình thu thập dữ liệu trước khi Git hoàn tất commit. Việc xử lý diễn ra trong luồng commit là một cách giải thích cho độ trễ trong kịch bản.

## Đối chiếu timeline

Git reflog ghi nhận các lần thay đổi của HEAD. NTFS USN Journal ghi nhận các thay đổi trên hệ thống tệp. Tôi đặt hai nguồn trên cùng trục thời gian để tìm commit liên quan nhất. Các bản ghi USN có cùng timestamp và cờ thay đổi tích lũy được dùng làm một mốc đối chiếu.
