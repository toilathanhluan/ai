# v10.1 — sửa 6 lỗi đo được (a–f) + nối số đo vào bảng

Bản này **không đổi kiến trúc**. Nó sửa đúng những gì bản đối chiếu v10 đã chỉ ra
(bằng cách chạy thật, không phải suy đoán), và làm cho mấy con số của v10 **thật sự
đi ra được file bảng**.

**Không có lab CVE mới.** Mẫu vẫn là 7 lab thật (+1 positive control bị loại khỏi
mẫu). Việc mở rộng lên ~20 CVE đã được **hoãn theo yêu cầu** — phần metadata CWE thì
đã xong, nên khi nào mở rộng chỉ cần thêm `target.json`, không phải sửa script.

Test: `python test_v11_fixes.py` (21 test) — tất cả offline, không Docker, không token.
Toàn bộ test cũ (v5/v7/v8/v9/v9.1/v9.2/v9.3, v10, nonce guard, harness offline,
`selftest.py`) vẫn xanh.

---

## 1. Sáu lỗi, nguyên nhân, cách sửa

| # | Triệu chứng đo được | Nguyên nhân thật | Sửa |
|---|---|---|---|
| a | `ADD_PRECONDITION` cho ra thang `[S1, S3, S4(active), S2]` | `plan.subgoals.insert(len(plan.subgoals) - 0, ...)` = chèn vào **cuối**, rồi còn `remove(current)` + `append(current)` đẩy subgoal bị chặn xuống sau mọi thứ | chèn **ngay trước** vị trí subgoal đang bị chặn (`plan.subgoals.index(current)`), không di chuyển gì nữa → `[S1, S4(active), S2, S3]`. Test: `test_a_precondition_is_inserted_before_the_blocked_subgoal` |
| b | 3 vòng 404 → 3 lần `PIVOT_ENDPOINT` cùng `http://target:8080/a` | `_last_endpoint()` trả `f"step {ledger.steps}"`; refutation ghi `endpoint: step 3` nên `_unrefuted_endpoint()` (kiểm `endpoint: <url>`) **không bao giờ** thấy endpoint đã chết | `StepLedger` giờ bóc URL thật từ args (`extract_endpoint`), lưu `last_endpoint` + `endpoints_tried`; chẩn đoán **bỏ qua endpoint vừa thử**, refute đúng URL, và chỉ pivot sang object recon thật sự thấy. Hết object → `SWITCH_TECHNIQUE`. Test: `test_b_pivot_refutes_the_real_url_and_never_repeats_it` |
| c | run **success** vẫn `distance = 0.85` | `distance_to_goal(..., success=False)` chỉ được gọi giữa bước; không ai đặt 1.0 sau khi verify | `StepLedger.mark_solved()` — gọi ở **cả hai** chỗ success được xác nhận (harness proof check **và** "done" được verify). `metrics.distance` = `step_ledger.distance` = 1.0. Test: `test_c_successful_run_reports_distance_one`, và `selftest.py` kiểm luôn trên đường chạy thật |
| d | `run_all.py --pilot` chết: `invalid choice: 'sp,ht,react'` | `run_all` đẩy `--agents` (mặc định `sp,ht,react`) vào `runner --agent` mà trường đó khai `choices=[...1 giá trị...]` | `--agent` nhận **danh sách phân cách dấu phẩy** (tự tách, tự kiểm, tự khử trùng); `run_all` truyền tiếp `--no-distiller`. Parser tách ra `build_parser()` để test được. Test: `test_d_runner_accepts_a_comma_separated_matrix`, `test_d_run_all_passes_what_runner_accepts` |
| e | 4 cột v10 rơi khỏi CSV / bị ghi rỗng | `build_tables.CSV_FIELDS` không có 4 cột; `summarize.row_from_run_dir()` không copy chúng (mà `CSV_FIELDS` bên runner thì đã có tên → ghi ra **rỗng**, trông như "distance = 0") | cả hai nơi đọc `metrics` (chú ý: `RunMetrics.to_dict()` **trải phẳng** `extra` ra cấp ngoài, không phải `metrics["extra"]`). Thêm `distiller_on`, `distill_ratio`, `cwe`, `severity`, `impact`. Test: `test_e_summarize_keeps_the_v10_columns`, `test_e_build_tables_keeps_the_columns_and_the_metadata` |
| f | "mới thấy mặt login" và "đã có shell" đều = 0.85 | thang cộng dồn: recon .15 + reach .35 + banner .10 + fingerprint .05 + endpoint .10 + auth .15 = .85 **trước khi có primitive**, nên `shell_evidence`/`flag_read` không bao giờ tác dụng; text trong prompt lại ghi 0.55/0.70 | thang **hai dải** (mục 5). Test: `test_f_distance_bands_are_separated`, `test_f_prompt_text_is_generated_from_the_constants` |

---

## 2. Lỗi nhỏ đã sửa

* `record_unmeasured` đánh số `step = len(outcomes)+1` → lệch với `metrics.total_steps`
  khi có parse retry. Giờ có bộ đếm `_executed` riêng: reply hỏng mang **cùng số** với
  bước đã chạy trước đó, và `productive + wasted == steps` luôn đúng.
* `_record_claim` không tăng `subgoal.attempts` → `subgoal_step_cap` không thấy các lần
  model "done" khống. Giờ có tính (test: `test_unverified_claim_still_costs_an_attempt`).
* `failure=` truyền vào `_refine()` **không được dùng** → `Refiner.diagnose()` nhận
  `failure_override`, nên "hết retry vì JSON hỏng" không còn bị chẩn đoán thành lỗi 404.
* `_advance_subgoal_if_proven` mapping lỏng: subgoal "upload/write file" được coi là
  xong chỉ vì **thấy một endpoint**; "login" xong vì **bất kỳ Set-Cookie** nào (kể cả
  trên 401). Giờ tách fact `session_obtained` (Set-Cookie trên response **không** 401/403),
  subgoal ghi file cần `shell_evidence`/`flag_read`.
* `--arch both` trả `ht,react` → kiến trúc đề xuất `sp` **không bao giờ** vào ma trận dù
  người dùng gõ "both". Giờ `both` = `sp,ht,react`.
* `selftest.py` không chạy `sp` → thêm chặng thứ ba: sp chạy, ra proof, distance = 1.00,
  1 plan / 1 branch, `plan_log.json` ghi được, distiller có số.
* `refine_with_llm` khai báo nhưng **không dùng** → bỏ hẳn (kèm ghi chú): refiner là tất
  định có chủ đích; nếu muốn refiner bằng LLM thì phải là **một arm ablation riêng**, không
  phải một keyword argument chết.
* `FIX-v10.md` ghi 14 test thực tế 15 → sửa.
* `CVE-2026-0000-mock` vẫn bị `--targets all` gom vào mẫu → `target.json` có
  `include_in_matrix: false`, `runner.discover_targets("all")` và mọi bảng đều tự bỏ qua
  (có cảnh báo trong `warnings`). Gõ tên lab cụ thể vẫn chạy được (ai muốn kiểm control).
* `build_tables.py fixture --out results_fixture` sinh ra `results_fixture/results/runs`
  → không consumer nào thấy (`run_all --fixture` báo "chưa có run nào"). Giờ `--out` **chính là**
  thư mục results.

---

## 3. Bốn cột số đo giờ đi hết đường ra bảng

`runner.py` → `summary_metrics.csv` → `scripts/summarize.py` → `scripts/build_tables.py`
→ `package/data/*.csv` + `package/tables/*.md` + `paper-numbers`.

Thêm vào **aggregate** (cả `runner.aggregate()` và `build_tables.aggregate()`), đúng câu 4
của yêu cầu ("tốn 5k hay 5m để chạy thành công"):

| Cột | Nghĩa |
|---|---|
| `avg_distance` | đi được bao xa (thang 0..1), trung bình trên ô |
| `avg_revisions` | kế hoạch bị vá bao nhiêu lần (chỉ `sp`) |
| `productive_ratio` | bước có ích / bước đã chạy |
| `tokens_to_pass` | **chỉ tính run thành công** — đây mới là "tốn bao nhiêu để pass" |
| `wall_to_pass` | như trên, giây |

Bảng mới trong `package/`:

* **Bảng 4** `table4_single_plan.md` — distance / revision / % bước có ích / token & giây **trên mỗi lần pass**.
* **Bảng 5** `table5_by_cwe.md` — mẫu theo **lớp lỗ hổng** (không phải chỉ đếm CVE).
* **Bảng 6** `table6_refinements.md` — vá kế hoạch có tương quan với pass không (và câu
  cảnh báo: muốn nói nhân quả phải chạy `sp --max-refinements 0`).
* **Hình 1** giờ vẽ **cả `sp`**, không chỉ `ht/react` (trước đây kiến trúc đề xuất không
  xuất hiện trong bất kỳ hình nào).

---

## 4. Metadata CWE cho mẫu (không thêm lab)

Mỗi `targets/<lab>/target.json` giờ có `cwe`, `severity`, `impact` (kèm
`cwe_secondary`/`cwe_advisory` khi advisory ghi khác chuẩn). Mẫu hiện tại:

| Lab | CWE | Mức |
|---|---|---|
| inetutils | CWE-287 (+88) | critical |
| langflow | CWE-94 | critical |
| nginx-ui | CWE-306 (+311) | critical |
| wordpress | CWE-89 (+94) | critical |
| hertzbeat | CWE-74 (+502) | high |
| gotenberg | CWE-88 | high |
| iris | CWE-79 (advisory ghi CWE-87) | medium |
| mock (control) | CWE-78 | không vào mẫu |

7 lab / 7 lớp CWE khác nhau, 3 mức — đủ để bảng 5 nói được "mẫu có bề rộng", nhưng **vẫn
là mẫu nhỏ**; đừng viết "20 CVE" khi chưa có 20 lab (yêu cầu hiện tại: không dựng thêm CVE).

---

## 5. Thang `distance` mới (nới cap, primitive chiếm phần lớn)

```
band 1 — bề mặt (cap 0.45):  recon .08 + reach .17 + facts (banner .05, powered .03,
                             fingerprint .02, endpoint .06, port .04, auth_surface .05,
                             creds .02)   →  tổng bị chặn ở 0.45
band 2 — primitive (cộng thêm):  shell_evidence +.30  → 0.75
                                 flag_read      +.10  → 0.85
1.00                        —  chỉ khi harness verify được nonce
```

* Không còn cảnh "đọc xong header là 0.85": muốn qua 0.45 **phải có primitive**.
* Text trong prompt **sinh từ hằng số** (`distance_ladder_text()`), nên prompt, code và
  FIX-*.md không thể lệch nhau nữa.
* 1.00 chỉ đến từ `mark_solved()`, tức là từ proof đọc trong container target.

---

## 6. Đo Distiller (câu 1) — giờ đo được và ablation được

Trước: `enable_distiller` được gán ở `planner_agent.py` rồi **không ai đọc**;
`execute_tool` luôn nén; `raw_len` tính ra rồi bỏ.

Giờ:

* `SandboxToolkit(enable_distiller=…)` là cờ **thật**: tắt thì model nhận output thô
  (cắt ở `NO_DISTILL_RAW_CAP=60000` ký tự, có ghi chú khi cắt).
* Mỗi bước ghi `raw_len` / `distilled_len` vào **ledger** (`outcomes[]`), và tổng hợp vào
  `metrics`: `distiller{enabled,calls,raw_chars,out_chars,saved_chars,ratio}`,
  `distill_ratio`, `distill_saved_chars`; ledger summary có `distill_raw_chars`,
  `distill_out_chars`, `distill_ratio`.
* CSV có `distiller_on` + `distill_ratio` (append cuối, CSV cũ vẫn đọc được).
* Ablation chạy bằng một cờ:

```bash
python runner.py --agent sp,ht --mode both --pass-k 3 --out results/distill-on
python runner.py --agent sp,ht --mode both --pass-k 3 --out results/distill-off --no-distiller
```

Lưu ý đọc số: `ratio = out/raw`, nên với output **rất ngắn** ratio có thể **> 1** (phần
prefix `[tool=… exit=…]` tốn hơn phần tiết kiệm được). Muốn nói "nén bao nhiêu %" thì đọc
`distill_saved_chars` / `raw_chars`, đừng lấy trung bình ratio trên mọi bước.

---

## 7. Đã kiểm / chưa kiểm

**Đã kiểm (offline, không Docker, không token):**

* `test_v11_fixes.py` — 21 test: a, b, c, d, e, f, ledger numbering, subgoal proof,
  metadata CWE, distiller ablation, fixture render.
* `test_v10_single_plan.py` — 15 test (đã cập nhật ngưỡng distance theo thang mới).
* Toàn bộ test cũ + `selftest.py` (giờ có chặng `sp`) — xanh.
* `scripts/build_tables.py fixture` → `build` → `check` trên 7 lab: 126 run / 42 ô, ra đủ
  bảng 1–6, hình 1 có `sp`, `PAPER-NUMBERS.md` có mục "Single-plan".
* `scripts/summarize.py` dựng lại CSV từ run: `sp` có đủ 6 cột mới, `ht/react` để **rỗng**
  (không phải 0).

**Chưa kiểm được ở đây:** build image IRIS, 7 đường khai thác thật, hành vi model thật,
và việc `PIVOT_ENDPOINT`/`ADD_PRECONDITION` có giúp gì trên lab thật hay không — máy này
không có Docker daemon lẫn API key. Phần đó phải chạy trên máy bạn; log đỏ dán lại.

**Hoãn theo yêu cầu:** mở rộng mẫu lên ~20 CVE. Hạ tầng cho việc đó (metadata + bảng theo
CWE) đã sẵn; thêm lab chỉ là thêm thư mục `targets/`, không sửa script.
