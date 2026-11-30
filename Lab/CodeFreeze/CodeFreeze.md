# CodeFreeze Lab

## Kịch bản

Một lập trình viên làm việc từ xa báo rằng lệnh `git commit` mất nhiều thời gian hơn bình thường. Vài ngày sau, đội Threat Intelligence phát hiện dữ liệu nội bộ của doanh nghiệp bị rao bán. Đội ứng phó sự cố thu thập bản sao pháp chứng của máy trạm để dựng lại timeline và tìm nguyên nhân của độ trễ khi commit.

## Initial Access

### Cuộc họp Google Meet

Lập trình viên nhớ đã chạy một script “audit” do người tự xưng là kiểm toán viên gửi trong cuộc họp. Tôi lọc tiêu đề có từ `meet` trong bảng `moz_places` của Firefox. Mốc truy cập trang Google Meet là **13:01:53.237 UTC ngày 21/01/2026**.

![Mốc truy cập Google Meet được chuyển sang UTC trong CyberChef](<images/meet-timestamp.png>)

### Lệnh PowerShell giả dạng audit

Lịch sử lệnh ghi nhận một lần gọi PowerShell với nội dung được mã hóa, xen giữa các thao tác Git. Khi phân tích nội dung, tôi thấy script hiển thị một bài kiểm tra workstation, kiểm tra công cụ phát triển và tạo báo cáo CSV, HTML.

![Phần mở đầu của script kiểm tra workstation](<images/audit-header.png>)

Một đoạn giả làm bài kiểm tra tốc độ có hành vi tải và khởi chạy thêm một tệp thực thi. Tôi tìm thấy tệp thực thi tương ứng trong timeline lúc **13:04:32**. Đây là dấu vết trên hệ thống tệp tại thời điểm đó.

## Discovery

Trong Security log, lúc **13:10:32 ngày 21/01/2026**, có **19 bản ghi Event ID 4799** cùng quy về `notepad.exe`. Các nhóm được truy vấn gồm `Administrators`, `Remote Desktop Users` và `Remote Management Users`. Event ID 4799 ghi nhận việc liệt kê thành viên nhóm bảo mật cục bộ. [Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4799)

![Security log ghi nhận 19 truy vấn nhóm cục bộ với cùng tên tiến trình](<images/group-enumeration.png>)

## Privilege Escalation

Trong artefact hệ thống tệp, tôi thấy thư mục dữ liệu của AnyDesk và ba bản ghi trỏ đến cùng một DLL trong thư mục đó.

![Thư mục AnyDesk trong artefact hệ thống tệp](<images/anydesk-artifact.png>)

Tôi đối chiếu tên DLL với hive `SYSTEM` và thấy cấu hình của một dịch vụ Windows tham chiếu đến cùng tệp. Hai nguồn bằng chứng liên kết DLL trên đĩa với cấu hình dịch vụ. Kịch bản lab mô tả đây là bước chuẩn bị leo thang đặc quyền.

## Persistence

Timeline ghi nhận tệp `pre-commit` lúc **12:50:22 ngày 22/01/2026**. Git gọi hook này trước khi hoàn tất commit nếu repository sử dụng thư mục hook tương ứng. [Git Hooks](https://git-scm.com/docs/githooks#_pre_commit)

Qua phân tích tĩnh, tôi thấy hook gọi một script bên ngoài trong luồng commit. Git chờ hook hoàn tất trước khi tạo commit. Việc chờ thêm bước xử lý này phù hợp với triệu chứng commit chậm mà lập trình viên báo.

## Exfiltration

Script được thiết kế để tìm dữ liệu nhạy cảm trong repository và chuyển kết quả ra ngoài. Ở lần quét đầu, nó đọc cả các tệp Git theo dõi lẫn nội dung đang staged, rồi tạo một tệp đánh dấu. Khi tệp đánh dấu đã tồn tại, các lần chạy sau chỉ kiểm tra nội dung đang staged. Đây là hành vi ghi trong mã nguồn phân tích tĩnh.

## Đối chiếu với lịch sử commit

Dòng `commit (initial)` trong reflog ngày **13/01/2026** ghi nhận lúc khởi tạo repository. Tệp hook xuất hiện sau đó, ngày **22/01/2026**.

Tôi đối chiếu dấu vết tạo tệp đánh dấu trong NTFS USN Journal với reflog. Ba bản ghi có cùng timestamp cho thấy các cờ thay đổi tích lũy của tệp trong một chuỗi thao tác. [Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/fileio/change-journal-records)

| Bằng chứng | Thời điểm ngày 22/01/2026, UTC |
| --- | --- |
| Timestamp trong reflog của commit liên quan đầu tiên | 13:10:39 |
| Tạo tệp đánh dấu | 13:10:53 |

Mốc reflog sớm hơn dấu vết tạo tệp đánh dấu **14 giây**. Git có thể lấy timestamp cho reflog trước khi hook hoàn tất. Đối chiếu này giúp liên kết commit với lần chạy đầu của script theo kết quả lab. [Mã nguồn Git](https://github.com/git/git/blob/master/builtin/commit.c)
