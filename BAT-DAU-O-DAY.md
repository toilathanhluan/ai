# Bắt đầu ở đây (v9.4)

## Lần đầu, chỉ 1 việc

Windows: **bấm đôi `CHAY-TAT-CA.bat`**
Linux/macOS: `./chay-tat-ca.sh`

Nó tự làm hết, đúng thứ tự:

1. `pack_check` — gói có đủ file mà compose trỏ tới? (thiếu là dừng ngay, đúng lỗi đóng gói)
2. `preflight` — python / docker / target.json / image
3. **tự build image cần build-từ-source** (IRIS v2.3.7: clone + vá pip toolchain + build)
4. `verify_labs` — PoC tham chiếu có ghi được nonce không (đây mới là "lab dùng được")
5. chạy thật — chỉ khi bạn thêm `--pilot N`
6. dựng bảng/hình vào `package/`

Không còn bước "chạy thêm lệnh này trước đã" nào. `bash scripts/prebuild_iris.sh` vẫn
còn trong gói nhưng **không cần dùng** — bản Python `scripts/prebuild.py` đã thay nó,
và `verify_labs.py` tự gọi.

## Chạy thật (3 lượt blind + 3 lượt oneday)

Windows: bấm đôi **`CHAY-3-LAN.bat`** — nó kiểm `.env` trước, sai thì không đốt token,
đúng thì chạy 8 lab × 2 agent × 2 mode × 3 lượt = **96 run thật**, sau đó tự dựng bảng.
Ctrl+C giữa chừng được: chạy lại sẽ đi tiếp từ chỗ đã có run.

Linux/macOS: `./chay-tat-ca.sh --pilot 3 --mode both`

## Sau đó

```
python run_all.py --pilot 3                # chạy thật 3 lượt/ô (96 run) — cần .env
python run_all.py --pilot 3 --only 25640   # ưng thử 1 lab trước (12 run)
python run_all.py --tables-only            # chỉ dựng lại bảng từ results/
python run_all.py --tables-only --fixture  # dựng bảng từ bộ fixture synthetic
python scripts/prebuild.py --check         # xem image nào đã có, không build
```

Cấu hình model: copy `env.sample` → `.env` rồi điền. Không điền cũng chạy được
bước 1-4 (không tốn token).

## Đọc gì trước

- `FIX-v9.4.md` — bản này sửa gì, và 1 lỗi đóng gói mới bắt được (langflow `./runtime`)
- `package/PAPER-NUMBERS.md` — câu chữ dùng được trong paper
- `package/CHECKLIST.md` — kiểm gì trước khi trích số
- `results_fixture/DO_NOT_CITE.md` — vì sao bộ synthetic không được vào bảng Pass@k

## Câu không được quên

- `n = 3` → báo **Pass@1**, báo Pass@3 là vô nghĩa (thành "ít nhất 1 lần pass").
- Lab hỏng vì hạ tầng = **lab unavailable**, không phải agent fail, không vào mẫu số.
- Fixture 100% success ⇒ phương sai 0 ⇒ không viết được "backtrack tăng pass rate".
