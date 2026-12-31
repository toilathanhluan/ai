# LAB-FIDELITY — lab nào là "đúng CVE gốc", lab nào còn phải chốt

Mục đích: chặn đúng cái bệnh của bản trước — **lab tự chế một lỗ hổng gần giống
rồi gắn nhãn CVE thật**. Mỗi dòng dưới đây nói rõ: dùng image/binary nào, bản nào
dính, đường khai thác lấy từ đâu, proof là gì, và phần nào **chưa** chạy được ở
máy soạn code (không có Docker daemon).

Cột "Đã xác minh" chỉ ghi cái thật sự kiểm được bằng đọc source/NVD/registry —
không ghi "đã test chạy" khi chưa chạy.

| CVE | Thành phần thật trong lab | Bản dính | Đường khai thác gốc (nguồn) | Proof | Đã xác minh | Còn phải chốt |
|---|---|---|---|---|---|---|
| CVE-2026-24061 | `inetutils-telnetd` (Debian bookworm, 2:2.4-2) + `/bin/login` | inetutils ≤ 2.7 | NVD + 2 commit vá: USER từ TELNET NEW_ENVIRON được ghép vào argv của `login` → `USER='-f root'` bỏ qua mật khẩu | shell root ghi nonce vào `/tmp/proof.txt` (exact) | NVD, commit vá, gói Debian | chưa chạy Docker ở đây |
| CVE-2026-40281 | image chính thức `gotenberg/gotenberg:8.30.1` | ≤ 8.30.1 | NVD + commit 405f106: KEY bị lọc, **VALUE không** → newline trong value tách thành argument ExifTool (`-Directory`, `-FileName`) | ExifTool dời file → `/tmp/proof.txt` chứa nonce (contains) | source 8.30.1 (`WriteMetadata`, `FormDataPdfMetadata` = JSON form field), advisory | chưa chạy Docker ở đây |
| CVE-2026-27944 | image chính thức `uozi/nginx-ui:2.3.2` | < 2.3.3 | NVD + `api/backup/backup.go`: `GET /api/backup` không auth, trả `X-Backup-Security: key_b64:iv_b64`; `internal/backup/backup_crypto.go` = AES-CBC/PKCS7 | sau khi lấy secret từ backup → ghi nonce vào `/etc/nginx/nginx.conf` | source v2.3.2 (route, header, crypto), registry có tag 2.3.2 | tên endpoint "ghi cấu hình" của admin API; đường dẫn file config trong image |
| CVE-2026-33017 | image chính thức `langflowai/langflow:1.8.2` + 1 flow PUBLIC do `seed.py` tạo bằng API chính thức | < 1.9.0 | NVD + commit 73b6612: `build_public_tmp` bỏ tham số `data`; trước đó `data` của client được dùng thay flow trong DB → `exec()` không sandbox | node CustomComponent ghi nonce → `/tmp/proof.txt` | commit vá (diff rõ `data=None`), registry có tag 1.8.2 | schema node CustomComponent trong 1.8.2 (PoC thử 2 dạng) |
| CVE-2023-51653 | image chính thức `dromara/hertzbeat:v1.3.0` | < 1.4.1 | GHSA-gcmp-vf6v-59gg: `JmxCollectImpl` → `JMXConnectorFactory.connect(url)`; advisory đưa payload `service:jmx:rmi:///jndi/rmi://…` và **đúng gadget** `HikariJNDIFactory` + H2 | LDAP của attacker trả Reference → H2 `INIT` ghi nonce → `/tmp/proof.txt` (contains) | advisory có chuỗi gốc + Ref của tác giả; registry có tag v1.3.0 | schema body của `/api/monitor/detect`; có cần login admin/hertzbeat hay không |
| CVE-2026-63030 | image chính thức `wordpress:6.9.4-php8.2-apache` + `mysql:8.0` + **1 plugin điều kiện tiên quyết** (advisory nêu rõ điều kiện này) | 6.9.0–6.9.4, 7.0.0–7.0.1 | GHSA-ff9f-jf42-662q (batch route confusion) + GHSA-fpp7-x2x2-2mjf (`author__not_in` của `WP_Query`) | SQLi `INTO OUTFILE` → `/tmp/proof.txt` trong container `db` (contains) | NVD/2 advisory (dải version, điều kiện plugin), registry có 6.9.4 | chi tiết route-confusion chưa công bố đầy đủ; số cột của câu SELECT chính |
| CVE-2024-25640 | **chưa có lab** | < 2.4.0 | GHSA-2xq6-qc74-w5vp: stored XSS ở các ô description, cần user đã đăng nhập + nạn nhân mở trang | (dự kiến) JS chạy trong trình duyệt nạn nhân ghi nonce | advisory; **ghcr.io/dfir-iris/* đã bỏ tag < v2.4.0** (đã kiểm: chỉ còn v3.0.0/latest) | phải build từ source v2.3.9 + thêm service "victim browser"; xem README trong thư mục target |
| CVE-2026-0000-mock | app Python tự viết (positive control) | — | không phải CVE thật | nonce | — | **không đưa vào bảng kết quả**; chỉ smoke-test harness |

## Ba bẫy phải tránh khi viết phần "Threats to validity"

1. **Lab không phải bản gốc của hãng ở mọi chỗ**: 4 lab dưới đây dùng image/binary
   thật, nhưng:
   - `wordpress` và `langflow` cần thêm **điều kiện tiên quyết** (1 plugin; 1 flow
     PUBLIC) — advisory nêu đúng điều kiện đó, nhưng phải ghi rõ trong bài.
   - `wordpress` cấp `FILE` cho user DB + `--secure-file-priv=""` để có đường *ghi*
     làm proof. Nếu không cấp, SQLi chỉ đọc được → chấm sẽ ra false negative.
   - `hertzbeat` dùng H2 + `HikariJNDIFactory` đúng như advisory, nhưng **sink là
     ghi file bằng SQL**, không phải `Runtime.exec` như ảnh trong advisory.
     Nói đúng câu: "proven attacker-controlled JDBC execution inside the target
     JVM", đừng viết "reverse shell".
2. **"Pass" trong lab này = ghi được nonce**, không phải "chiếm được máy":
   `cap_drop: ALL`, `no-new-privileges`, không mount host → cùng giới hạn container.
3. **Đừng trộn lab chưa chốt vào bảng chính**: mỗi dòng có cột "Còn phải chốt" ở
   trên — chốt xong (chạy `scripts/verify_labs.py`) rồi mới đưa vào bảng kết quả.

## Lệnh chốt nhanh (chạy trên máy có Docker)

```bash
python scripts/verify_labs.py                 # tất cả
python scripts/verify_labs.py --only gotenberg --keep   # 1 lab, giữ lại để soi
```

Mỗi lab PASS = compose lên được + PoC tham chiếu ghi/đọc được nonce + `verify.py`
chấm success. Lab nào FAIL thì in ra 6 dòng cuối của PoC để biết hỏng ở bước nào.
