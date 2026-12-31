# STATUS — CVE-Docker benchmark (bản đang làm việc)

## Phiên bản hiện tại

**v10.1** (vá lỗi trên nền v10 single-plan). Gói giao: `cve-benchmark-fixed-v11.zip`.

| | |
|---|---|
| Kiến trúc | 1 plan + Refiner tất định (v10), so với `ht` (backtrack) và `react` (baseline) |
| Test offline | `test_v11_fixes.py` (21) + `test_v10_single_plan.py` (15) + bộ v5/v7/v8/v9.x + `selftest.py` — **tất cả xanh** |
| Mẫu lab | 7 lab thật (iris còn `unverified`) + 1 control tổng hợp bị loại khỏi mẫu |
| Dữ liệu trong gói | `results_fixture/` = **fixture tổng hợp** (126 run / 42 ô), không phải số đo |

## Vòng này đã làm gì

1. Sửa 6 lỗi a–f mà bản đối chiếu chỉ ra (chi tiết + test: `FIX-v11.md`).
2. Sửa 9 lỗi nhỏ (step numbering, claim attempts, `failure=` không dùng, mapping subgoal,
   `--arch both` thiếu `sp`, selftest không chạy `sp`, số test sai trong doc,
   `refine_with_llm` là cờ chết, mock lọt vào mẫu, fixture lồng sai thư mục).
3. Nối 4 cột v10 ra tới bảng: `runner.py` → `summarize.py` → `build_tables.py` → `package/`;
   thêm `avg_distance`, `avg_revisions`, `productive_ratio`, `tokens_to_pass`, `wall_to_pass`.
4. Bảng mới 4/5/6 + hình 1 có `sp`; `target.json` có `cwe`/`severity`/`impact`; bảng theo CWE.
5. Đo distiller: ledger per-step `raw_len`/`distilled_len`, `metrics.distiller`, CSV
   `distiller_on`/`distill_ratio`, cờ `--no-distiller` để ablation.
6. Thang `distance` hai dải (bề mặt cap 0.45 → primitive 0.75/0.85 → verify 1.00),
   text trong prompt sinh từ hằng số.

## Đã loại trừ (đừng làm lại từ đầu)

* **Không dựng thêm CVE/lab** — theo yêu cầu của bạn. Mẫu vẫn 7 lab; hạ tầng metadata CWE
  đã xong nên mở rộng chỉ là thêm thư mục `targets/`.
* `enable_distiller` giờ là cờ thật ở `SandboxToolkit`; đừng "sửa" lại bằng cách thêm cờ
  thứ hai ở agent.
* `RunMetrics.to_dict()` **trải phẳng** `extra` ra cấp ngoài (`metrics["distiller"]`,
  không phải `metrics["extra"]["distiller"]`). Mọi chỗ đọc mới đều dựa vào điều này.
* `refine_with_llm` đã bị bỏ có chủ đích (refiner tất định). Muốn refiner bằng LLM thì
  phải là arm ablation riêng.

## Chưa kiểm / việc còn lại (cần máy có Docker + API key)

* Chạy 7 đường khai thác thật (`run_all.py --pilot 3`), chốt `CVE-2024-25640-iris`.
* Xem `PIVOT_ENDPOINT` / `ADD_PRECONDITION` có giúp gì trên log thật (offline chỉ chứng
  minh logic đúng, không chứng minh hiệu quả).
* Ablation distiller: chạy 2 lần (`--no-distiller`) rồi so pass@1 + token.
* Mở rộng mẫu lên ~20 CVE khi bạn cho phép.

## Lệnh kiểm nhanh (không tốn token)

```bash
python test_v11_fixes.py
python test_v10_single_plan.py
python selftest.py
python scripts/build_tables.py fixture --out results_fixture --targets targets --runs 3
python scripts/build_tables.py build --results results_fixture --out package --targets targets --pass-k 3
python scripts/build_tables.py check --results results_fixture
```
