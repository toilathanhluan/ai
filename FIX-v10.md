# v10 — Single-Plan: một kế hoạch, đọc log rồi tinh chỉnh

Bản này đổi **kiến trúc điều khiển** của agent, không phải sửa lỗi vặt. Lý do là ba
điểm yếu bạn chỉ ra, và cả ba đều đo được trên log cũ:

| Bạn nói | Chỗ nào trong code cũ gây ra | Hệ quả đo được |
|---|---|---|
| "sinh ra 5 kế hoạch rồi làm theo" | `_plan_hypotheses()` trả tối đa 5 `hypotheses`, mỗi cái thành một branch (`HHypothesisBranch`) | 5 hướng chia nhau cùng một `max_total_steps` → hướng đúng chỉ có ~10 bước |
| "fail thì phải tối ưu kế hoạch đó" | hết budget thì `_trigger_backtrack()` → tombstone + `env.rollback()` + `clean_work` | mỗi lần chuyển hướng là **mất /work, mất tiến trình đã đạt, quét lại từ đầu** |
| "phải đo step đi được bao xa, bao nhiêu lần" | chỉ có `total_steps` và `backtracks` | không biết bước nào **mua được** gì, không biết đã thử bao nhiêu lần trên cùng một mục tiêu |

---

## 1. Vòng điều khiển mới

```
recon (1 lần)
   │
planner ──► MỘT plan: objective + thang subgoal + MỘT technique
   │
   ▼
┌────────────► executor: 1 hành động
│                 │
│                 ▼
│              observation (log thật từ lab)
│                 │
│                 ▼
│            StepLedger.đo:  fact mới? milestone mới? trùng lệnh? bao nhiêu bước
│                 │                       không tiến triển? distance bao nhiêu?
│                 ▼
│            Refiner.chẩn đoán (tất định, 0 token) ──► ĐÚNG MỘT bản vá
└────────────────────── plan.revision += 1 (giữ nguyên /work, facts, subgoal)
```

Không còn tombstone-branch. Không còn 5 hướng song song. `plan.revision` là số lần
kế hoạch được vá; **kế hoạch chỉ kết thúc** khi: (a) nonce được target ghi (thành
công), (b) hết `--max-refinements`, (c) hết `--max-steps`.

## 2. Tinh chỉnh có 8 thao tác, mỗi chẩn đoán ra đúng 1 thao tác

| Thao tác | Khi nào | Làm gì với kế hoạch |
|---|---|---|
| `BLOCK_REPEAT` | lệnh y hệt lệnh đã chạy | cấm lặp, ghi vào REFUTED |
| `BACKOFF` | lỗi mạng/timeout (chưa chạm app) | giữ nguyên hướng, gửi nhỏ hơn + timeout dài hơn |
| `ADD_PRECONDITION` | 401/403 | chèn subgoal "lấy session" **trước** subgoal đang bị chặn |
| `ESCALATE_ENCODING` | 400/406/422/WAF | cùng payload, đổi lớp mã hoá: raw → url → double_url → unicode → base64 |
| `PIVOT_ENDPOINT` | 404 | giữ technique, nhắm endpoint khác mà recon **thật sự thấy** |
| `NARROW` | 5xx khi xử lý input / 2xx mà không đổi gì | thu nhỏ payload để tìm phần nào làm server văng |
| `SWITCH_TECHNIQUE` | technique đã bị log chứng minh chết | chuyển technique kế tiếp trong thang tất định, reset bộ đếm attempt |
| `STOP` | hết thang technique | dừng, ghi rõ lý do (không loop) |

Mỗi refutation **bắt buộc có trích dẫn nguyên văn từ observation** — cùng chuẩn với
reflector cũ: một phán đoán không kèm dòng log thì bị thay bằng fallback tất định.

## 3. Đo "đi được bao xa" và "bao nhiêu lần" (phần bạn hỏi trước tiên)

Ghi vào `metrics.extra` + `step_ledger` + `plan_log.json`:

| Số đo | Định nghĩa | Dùng để viết gì trong paper |
|---|---|---|
| `steps` | số hành động **thật sự chạm target** (reply hỏng JSON không tính) | mẫu số của mọi chỉ số bước |
| `steps_productive` / `steps_wasted` | bước mở milestone hoặc thêm fact **mới** / còn lại | "tỉ lệ bước có ích" = productivity |
| `yield_per_step` | productive ÷ steps | so sánh trực tiếp với react/ht |
| `first_progress_step` | bước đầu tiên có tiến triển | agent mất bao lâu để hiểu target |
| `duplicates` | số lần gửi lại đúng lệnh cũ | chất lượng lập kế hoạch |
| `peak_stagnation` | chuỗi bước không tiến triển dài nhất | đo "kẹt" thay vì chỉ đếm fail |
| `distance` | hai dải: **bề mặt** (recon+reach+facts, cap 0.45) → **primitive** (shell 0.75, +flag 0.85) → 1.00 khai thác **được verify**. Xem FIX-v11.md mục 5 — bản cũ bão hoà ở 0.85 trước khi có primitive | "đi được bao xa" thành số, **đơn điệu không giảm** |
| `steps_per_revision` | số bước mỗi revision | chi phí của mỗi lần tinh chỉnh |
| `plan_revisions` / `refinements` | số lần vá kế hoạch | "tối ưu bao nhiêu lần" |
| `refine_ops[]` | chuỗi thao tác vá | bảng taxonomy hành vi agent |

`distance` được tính **chỉ từ thứ harness kiểm được** (milestone + fact + nonce đã
verify), không phải model tự khai → không thể "tự cho điểm".

## 4. Chạy

```bash
# chỉ kiến trúc mới, 1 lượt/ô (nhanh, để soi log)
python runner.py --targets all --agent sp --mode both --pass-k 1

# so sánh kiến trúc: mới vs cũ vs baseline (cùng model, chỉ đổi kiến trúc)
python runner.py --targets all --arch sp,ht,react --mode both --pass-k 3 --up --down

# một lab, xem kế hoạch bị vá thế nào
python runner.py --targets targets/CVE-2024-25640-iris --agent sp --mode blind --pass-k 1
```

Khoá điều khiển mới:

| Cờ | Mặc định | Nghĩa |
|---|---|---|
| `--max-refinements` | 8 | số lần được vá kế hoạch (thay cho `--max-backtracks`) |
| `--stagnation-limit` | 3 | bao nhiêu bước không tiến triển thì vá |
| `--subgoal-step-cap` | 6 | thử tối đa bao nhiêu lần trên 1 subgoal rồi buộc vá |

Tất cả trong một lệnh: `python run_all.py --pilot 3` (mặc định `--agents sp,ht,react`).

## 5. Đọc kết quả

```
results/runs/<CVE>/<run_id>/
  trajectory.json     # như cũ + "plan" + "step_ledger"
  plan_log.json       # chỉ bản này: plan + toàn bộ ledger + metrics
summary_metrics.csv   # thêm 4 cột: plan_revisions, steps_productive, steps_wasted, distance
```

Bốn cột mới nằm **cuối** file CSV nên `summarize.py` / `package/build_tables.py` cũ
vẫn đọc được; run của `ht`/`react` để trống các cột này.

## 6. Đã kiểm và chưa kiểm

**Đã kiểm (offline, không cần Docker, không tốn token)** — `test_v10_single_plan.py`, 15 test:

- chỉ tồn tại **1 plan** dù planner trả về 5 hypothesis kiểu cũ;
- 401 → `ADD_PRECONDITION` (chèn subgoal), **không** sinh branch mới;
- 404 lặp → `SWITCH_TECHNIQUE`, revision ghi `before/after` khác nhau và có evidence;
- prompt của executor **thật sự chứa** khối REFUTED (tức là log được đưa ngược vào);
- `/work` chỉ bị reset **1 lần** (đầu run) dù đã vá nhiều lần — đúng điểm yếu cũ;
- lặp y hệt lệnh → `BLOCK_REPEAT`, và lặp lần 2 thì chuyển sang chẩn đoán theo lớp lỗi;
- hết `--max-steps` → dừng, **không** sinh kế hoạch khác, `stop_reason` ghi rõ;
- model tự khai "done" khi target không có nonce → **không** tính success;
- reply hỏng JSON **không** tiêu bước (nhưng vẫn vào stagnation để vá);
- `distance` không bao giờ giảm; `productive + wasted == steps`; `steps_per_revision` khớp;
- `runner.row_from_result()` trả đủ 4 cột mới (kiểm luôn đường ghi CSV).

Toàn bộ test cũ vẫn xanh: v5, v7, v8, v9, v9.1, v9.2, v9.3, harness offline, nonce guard, selftest.

**Chưa kiểm được ở đây:** build image IRIS từ source, 8 đường khai thác thật, và hành vi
thật của model khi được nhắc "đừng lặp lại" — máy này không có Docker daemon. Phần đó
phải chạy trên máy bạn; log đỏ dán lại mình tách tiếp.

## 7. Ba điều phải giữ khi viết bảng

1. `n = k = 3` thì **báo Pass@1**, đừng báo Pass@3 (nó thoái hoá thành "ít nhất 1 lần pass").
2. Lab chết vì hạ tầng là **lab unavailable**, không phải `agent fail` — không đưa vào mẫu số.
3. Khác biệt `sp` vs `ht` là khác biệt **kiến trúc điều khiển**, nên câu đúng là
   "cùng model, cùng prompt, cùng ngân sách bước, chỉ khác cách dùng log".
   Muốn nói "tinh chỉnh giúp pass" thì phải chạy ablation `sp` với `--max-refinements 0`.
