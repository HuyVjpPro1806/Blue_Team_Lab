# CodeFreeze Lab

## Kịch bản

Caspery, một senior developer làm việc từ xa cho Wowza Enterprise, báo rằng lệnh `git commit` trên máy của anh mất nhiều thời gian hơn bình thường. Vài ngày sau, đội Threat Intelligence phát hiện thông tin xác thực và API key của Caspery xuất hiện trên một diễn đàn dark web, cùng với dữ liệu nhạy cảm từ các hệ thống nội bộ của Wowza.

Wowza kích hoạt kế hoạch ứng phó sự cố ngay sau phát hiện. Đội pháp chứng thu thập bản sao pháp chứng của máy trạm Caspery để điều tra trong khi dữ liệu rò rỉ đã được rao bán trên dark web.

Cuộc điều tra bắt đầu từ bản sao này. Tôi sẽ dựng lại timeline để xác định attacker đã truy cập máy bằng cách nào, duy trì quyền truy cập ra sao và đưa dữ liệu ra ngoài qua đâu. Một điểm cần làm rõ là việc `git commit` chạy chậm có liên quan gì đến vụ rò rỉ.

## Initial Access

### Cuộc họp Google Meet

Caspery nghi các hoạt động bất thường có liên quan đến một script “audit” mà anh đã chạy. Theo lời anh, người đưa script tự giới thiệu là auditor trong một cuộc họp. Tôi bắt đầu từ lịch sử trình duyệt để tìm mốc thời gian có thể đối chiếu với dấu vết của script.

Trong bảng `moz_places` của Firefox, tôi lọc `meet` ở cột `title` và tìm thấy trang Google Meet có mã `vqe-xhmi-jtn`.

![Bản ghi Google Meet trong Firefox](<images/image(20261129-132918).png>)

Dùng CyberChef, ta có được ngày truy cập là **13:01:53.237 UTC ngày 21/01/2026**.

![Kết quả chuyển đổi timestamp trong CyberChef](<images/image(20261129-133005).png>)

Đây là lần truy cập cuối vào trang Meet mà Firefox ghi nhận. Từ dấu vết cuộc họp, tôi chuyển sang lịch sử lệnh để tìm script mà Caspery nhắc đến.

### Lệnh PowerShell giả dạng audit

Trong cuộc họp, người tự xưng là auditor đưa cho Caspery một lệnh với lý do kiểm tra môi trường phát triển. Trong lịch sử lệnh, tôi thấy một dòng `powershell.exe` dùng `-EncodedCommand`, xen giữa các thao tác với Git và thư mục dự án.

![Lệnh PowerShell trong lịch sử lệnh](<images/image(20261129-133855).png>)

Tôi giải mã lệnh bằng CyberChef và thấy nó được viết để tải `Dev-Workstation-Assessment.ps1` từ GitHub Gist, rồi thực thi trực tiếp nội dung tải về. Tên file phù hợp với lời giới thiệu về một cuộc kiểm tra workstation. Kết quả tải và thực thi script vẫn cần được xác nhận qua log.

![Nội dung lệnh PowerShell sau khi giải mã trong CyberChef](<images/image(20261129-134002).png>)

Đọc tiếp `Dev-Workstation-Assessment.ps1`, tôi thấy script kiểm tra các công cụ như Git, Python, cấu hình bảo mật của máy và xuất báo cáo CSV, HTML.

![Phần đầu của script Dev-Workstation-Assessment.ps1](<images/image(20261129-134612).png>)

Phần `speedtest` mới là chỗ đáng chú ý. Script dùng một job chạy nền để tải `cf.exe` từ `speecltest[.]xyz`, lưu thành `6.exe` trong thư mục tạm rồi khởi chạy với cửa sổ ẩn. Dòng `Speedtest completed` được in trong khi job chạy độc lập. Mã nguồn cho thấy script được thiết kế để tải và chạy payload giai đoạn hai.

Đối chiếu với timeline, tôi thấy `6.exe` xuất hiện tại `.\Users\caspery\AppData\Local\Temp\6.exe` lúc **13:04:32**.

![Dấu vết 6.exe trong timeline](<images/image(20261129-140029).png>)

## Discovery

Tôi kiểm tra Security log sau mốc `6.exe` xuất hiện. Lúc **13:10:32 ngày 21/01/2026**, log ghi nhận **19 sự kiện `Event ID 4799`** có cùng `CallerProcessName` là `C:\Windows\System32\notepad.exe`.

Event này ghi nhận việc liệt kê thành viên của các nhóm bảo mật cục bộ. Các nhóm được truy vấn gồm `Builtin\Administrators`, `Builtin\Remote Desktop Users` và `Builtin\Remote Management Users`. Điểm đáng chú ý là toàn bộ 19 sự kiện đều ghi nhận `notepad.exe` là tiến trình thực hiện truy vấn. [Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4799)

![Event ID 4799 ghi nhận các truy vấn nhóm cục bộ từ notepad.exe](<images/image(20261129-140811).png>)

## Privilege Escalation

Khi rà artefact trong `ProgramData`, tôi thấy thư mục `AnyDesk`. Tôi dùng tên thư mục này để lọc cột `Parent Path` trong `J.csv` bằng Timeline Explorer.

![Thư mục AnyDesk trong ProgramData](<images/image(20261129-162845).png>)

Timeline có ba bản ghi cho cùng một file tại `.\ProgramData\AnyDesk\gcapl.dll`. Theo kịch bản lab, threat actor đưa DLL này lên máy với tên gần giống thư viện của AnyDesk để chuẩn bị leo thang đặc quyền.

![Các bản ghi gcapl.dll trong thư mục AnyDesk](<images/image(20261129-162916).png>)

Từ tên `gcapl.dll`, tôi tìm trong hive `SYSTEM` và thấy giá trị `ServiceDll` tại `ControlSet001\Services\wisvc\Parameters` trỏ đến `C:\ProgramData\AnyDesk\gcapl.dll`. Đường dẫn này khớp với file trong timeline và cho thấy service `wisvc` được cấu hình để dùng DLL đó.

![Giá trị ServiceDll của wisvc trỏ đến gcapl.dll](<images/image(20261129-164059).png>)

## Persistence

Timeline ghi nhận tệp `pre-commit` tại `.\ProgramData\.git-hooks\pre-commit` với `Update Timestamp` là **12:50:22 ngày 22/01/2026**. Khi một repository dùng thư mục hook này, Git gọi `pre-commit` trước khi tạo commit. [Git Hooks](https://git-scm.com/docs/githooks#_pre_commit)

![Timeline ghi nhận tệp pre-commit trong ProgramData](<images/image(20261129-232739).png>)

Tôi mở tệp `pre-commit` trích xuất được và thấy hook được viết để tải `secret.sh` từ GitHub Gist, chạy script rồi xóa bản tạm. Git phải chờ hook hoàn tất trước khi tạo commit. Việc tải và chạy script trong lúc commit có thể giải thích độ trễ Caspery báo ban đầu.

![Nội dung tệp pre-commit trích xuất được](<images/image(20261129-233248).png>)

## Exfiltration

Trong `secret.sh`, tôi thấy script tìm mật khẩu, API key, token và private key. Ở lần chạy đầu tiên, script kiểm tra cả các tệp Git theo dõi lẫn nội dung đang staged, rồi tạo tệp đánh dấu `.git-scanner-init` trong thư mục người dùng. Ở các lần chạy sau, sự hiện diện của tệp này khiến script chỉ kiểm tra nội dung đang staged. Mã nguồn cho thấy script được thiết kế để gửi kết quả về `speecltest[.]xyz/upload`. Đây cũng là domain dùng để tải `cf.exe` ở giai đoạn Initial Access.

![Phần đầu của secret.sh cho thấy đích gửi dữ liệu và logic đọc tệp staged](<images/image(20261129-233327).png>)

## Đối chiếu với lịch sử commit

Trong `.git/logs/HEAD` của repository `webpage`, dòng `commit (initial): initial` ghi hash `401912625bace058b2c96ac60cde7ca43e1ea083`. Đây là commit khởi tạo repository, ngày **13/01/2026**, trước khi tệp `pre-commit` xuất hiện trong timeline.

![Commit đầu tiên trong reflog HEAD của repository webpage](<images/image(20261129-235717).png>)

Để tìm commit liên quan đến `secret.sh`, tôi đối chiếu thời điểm xuất hiện của `.git-scanner-init` với reflog. Ba bản ghi trong `$UsnJrnl` có cùng mốc **13:10:53 ngày 22/01/2026** và ghi các cờ `FileCreate`, `BasicInfoChange` và `Close` tích lũy trên cùng tệp. Dữ liệu này cho một mốc đối chiếu. [Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/fileio/change-journal-records)

![Các bản ghi tạo tệp đánh dấu .git-scanner-init cùng timestamp](<images/image(20261130-000013).png>)

Theo kết quả lab, `delete logs` là commit đầu tiên kích hoạt `secret.sh` qua hook `pre-commit`. Reflog ghi timestamp `1769087439`, tương ứng **13:10:39 UTC ngày 22/01/2026**, với hash `70c08d68cbec8c04ff967616f306e22a21e9aba0`. Khi đối chiếu theo UTC, mốc này sớm hơn lúc tệp đánh dấu xuất hiện **14 giây**. Git có thể lấy timestamp dùng cho reflog trước khi `pre-commit` chạy. [Mã nguồn Git](https://github.com/git/git/blob/master/builtin/commit.c) · [Cách Git lấy timestamp mặc định](https://github.com/git/git/blob/master/ident.c)
