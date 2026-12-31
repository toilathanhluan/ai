# PAPER-DIRECTION — Đánh giá v10, chiến lược dựng CVE, và hướng đi paper

> Ghi ngày 2026-12-31. Tổng hợp từ cuộc trao đổi về:
> (1) đánh giá code v10 single-plan so với 7 câu hỏi nghiên cứu của thầy;
> (2) dựng CVE nhanh mà vẫn chuẩn;
> (3) kiểm "khai thác đúng hướng" so với CVE gốc;
> (4) các nguồn paper dựng lab theo cách nào;
> (5) hướng đi để phần việc hiện tại trở thành paper chính thức, có hướng mới so với
>     arXiv:2404.08144v2 và các paper 2024–2026.
>
> Đọc kèm: `FIX-v10.md`, `FIX-v11.md`, `docs/EVAL-COMPLIANCE.md`, `docs/LAB-FIDELITY.md`.
>
> **Cập nhật lần 2 (sau v10.1/v11, 2026-12-31):** đã đọc lại toàn bộ code hiện tại
> (`runner.py`, `verify.py`, `agents/*.py`, `scripts/*.py`, `targets/*/target.json`)
> và đối chiếu với các thiếu sót ghi trong tài liệu này. Kết quả: **§0.1** (đã thêm
> gì so với thiếu sót), các mục §1.3, §2.1–§2.4, §3.3, §4.4, §6.2, §7.11 đã được
> đánh dấu lại ✅/🟡/❌ ngay tại chỗ.

---

## 0. TL;DR

- **Trạng thái repo (v10.1/v11)**: tái hiện setup one-day của Fang et al. (arXiv:2404.08144v2)
  cùng các cơ chế mới: nonce proof, strict blind, distiller (đã đo được + có cờ `--no-distiller`),
  HT-Backtrack (v5–v9), Single-Plan (v10) và các bản vá v11: 6 lỗi a–f, 9 lỗi nhỏ, nối
  4 cột số đo ra bảng/hình, metadata `cwe`/`severity`/`impact`, thang distance hai dải.
- **Các thiếu sót §2.2–§2.4 của bản tài liệu này ĐÃ ĐƯỢC SỬA ở v11** (đối chiếu từng mục
  ở §0.1). **Còn thiếu thật** (chưa có trong code): G1 patched counterfactual, G2
  root-cause metadata, G3 `path_class`, negative control, `fetch_cve_meta.py`,
  `new_lab.py`, `docs/SELECTION.md`, bảng failure-class × CWE, và mẫu ~20 CVE.
- **Không tự dựng benchmark mới.** Dùng **evaluation suite derived**: ~20 CVE lấy từ
  Vulhub/CVE-Bench, chọn theo ma trận **CWE × thang kỹ thuật của agent**, mỗi lab qua
  cổng G0–G3: `env_ready` (PoC tham chiếu pass), `fix_ready` (bản vá → PoC fail),
  `cve_ready` (không mock/không test tĩnh/không rò rỉ), `path_class` (agent thắng đi
  đúng đường của CVE).
- **Hướng paper mới**: *control-loop science* — không hỏi "agent mạnh cỡ nào" (benchmark
  race) mà hỏi **"vòng điều khiển nào biến thất bại từng bước thành tiến bộ, và đo bằng
  gì"**. Đóng góp: Single-Plan refinement (8 toán tử) + StepLedger/distance + protocol
  kiểm chứng CVE + thực nghiệm có ablation.

---

## 0.1 Đã thêm gì so với các thiếu sót ghi trong tài liệu (đối chiếu v10.1/v11)

> Ghi sau khi đọc lại code hiện tại (2026-12-31). Ký hiệu: ✅ có trong code ·
> 🟡 làm một phần · ❌ chưa có. Phần lớn mục ✅ tới từ v11 (`FIX-v11.md`); các mục
> §2.2–§2.4 bên dưới là ảnh chụp của v10 nên đã được đánh dấu lại ngay tại chỗ.

### A. Các lỗi tài liệu đã chỉ (§2.2 a–f) — ✅ đã sửa hết

| Mục | Sửa gì | Chỗ trong code hiện tại |
|---|---|---|
| a | `ADD_PRECONDITION` chèn subgoal ngay **trước** subgoal bị chặn | `agents/plan.py` `Refiner.apply`: `blocked_at = plan.subgoals.index(current)` rồi `plan.subgoals.insert(blocked_at, ...)` (~1286–1303) |
| b | `PIVOT_ENDPOINT` refute đúng URL, không lặp lại endpoint đã chết | `StepLedger.endpoints_tried` (`plan.py` ~360, 413, 528), `extract_endpoint`, `Refiner._unrefuted_endpoint(..., skip=...)` (~1194); hết endpoint thì `SWITCH_TECHNIQUE` |
| c | run thành công báo `distance = 1.0` | `StepLedger.mark_solved()` (`plan.py` 476), gọi ở cả hai nhánh success (`single_plan.py` ~319 và ~431); `metrics.distance = ledger.distance` |
| d | `run_all.py --pilot` chết vì `--agent sp,ht,react` | `runner.resolve_agents()` tách danh sách phân cách dấu phẩy (`runner.py` ~383–414), `build_parser()` tách riêng (~462) |
| e | 4 cột v10 rơi khỏi CSV / bị ghi rỗng | xem mục B |
| f | thang distance bão hoà ở 0.85 trước khi có primitive | thang hai dải: `SURFACE_CAP = 0.45`; `PRIMITIVE_DISTANCE = {shell_evidence: .30, flag_read: .10}`; `DISTANCE_CAP_UNVERIFIED = 0.85`; 1.00 chỉ qua verify (`plan.py` 66–108, `distance_to_goal` 201); text prompt sinh từ `distance_ladder_text()` |

### B. Số đo v10 ra tới bảng (câu 2 + 4) — ✅

- `runner.CSV_FIELDS` (`runner.py` 86–125) có `plan_revisions`, `steps_productive`,
  `steps_wasted`, `distance`, `distiller_on`, `distill_ratio`.
- `scripts/summarize.py` `row_from_run_dir` (~69–139) copy đủ các cột đó từ `metrics`
  (hết cảnh chạy lại `summarize.py` là cột bị ghi rỗng).
- `scripts/build_tables.py`: `CSV_FIELDS` (44–57) có thêm 6 cột + `cwe`, `severity`,
  `impact`; `load_target_meta()` (108) đọc metadata từ `target.json`; `aggregate()`
  (618–658) có `avg_distance`, `avg_revisions`, `productive_ratio`, `tokens_to_pass`,
  `wall_to_pass`; `cwe_table()` (730); `refinement_table()` (755).
- Bảng mới trong `package/tables/`: `table4_single_plan.md` (998),
  `table5_by_cwe.md` (1018), `table6_refinements.md` (1030); hình 1 vẽ cả `sp`
  (`arms = [("sp-single-plan", "sp"), ...]`, 1060).
- `runner.aggregate()` (331–380) cũng có 5 cột trên; `tokens_to_pass` / `wall_to_pass`
  chỉ tính trên run pass.
- Còn thiếu: bảng fail-step / failure class theo CWE (E6) — `StepLedger.summary()` có
  `by_failure` và `stop_reason` từng run nhưng chưa có renderer tổng hợp; chưa có số thật
  (mọi số trong `results_fixture/` là fixture tổng hợp); chưa có CI.

### C. Distiller (câu 1) — ✅ cờ thật + đo được + ablation được

- `SandboxToolkit(..., enable_distiller=...)` (`agents/tools.py` 144, 162–169): tắt thì
  trả output thô cắt ở `NO_DISTILL_RAW_CAP = 60000` (53, 511–527).
- `distill_stats()` (171–180) trả `{enabled, calls, raw_chars, out_chars, saved_chars, ratio}`;
  mỗi bước `last_distill` có `raw_len`/`distilled_len` (502–508).
- `planner_agent._accumulate_distill()` (1043–1051) đưa vào `metrics.extra["distiller"]`,
  `distill_ratio`, `distill_saved_chars`; `single_plan` thừa hưởng. Ledger summary có
  `distill_raw_chars`/`distill_out_chars`/`distill_ratio` (`plan.py` 600–608).
- CSV có `distiller_on`, `distill_ratio`; cờ `--no-distiller` ở `runner.py` 502 và
  `run_all.py` 103/185.
- Lưu ý đọc số (FIX-v11 §6): `ratio = out/raw` nên với output rất ngắn ratio có thể > 1;
  muốn nói "nén bao nhiêu %" thì đọc `saved_chars / raw_chars`.
- Chưa làm: chạy 2 nhánh ablation thật để có số (cần Docker + API key).

### D. Metadata mẫu (câu 5 + 7) — 🟡

- 7 lab thật có `cwe`, `severity`, `impact` (+ `cwe_secondary`/`cwe_advisory`) trong
  `target.json`; `build_tables` nhóm bảng 5 theo CWE. Lab mock có
  `include_in_matrix: false` → `runner.discover_targets("all")` và `build_tables.collect_runs`
  tự bỏ, không lọt vào bảng.
- Còn thiếu trong `target.json`: `cvss`, `published`, `fix_commit`, `fixed_version`,
  `fixed_image`, `root_cause`, `exploit_signature`, `lab_concessions[]`. CWE/severity hiện
  **vẫn là nhãn người soạn suy từ advisory**, chưa đối chiếu NVD chính thức (đúng ghi chú §6.2).
- Mẫu vẫn 7 lab thật (7 CWE / 3 mức; IRIS `lab_status: unverified`) + mock; chưa lên ~20
  (đã hoãn theo yêu cầu — xem `STATUS.md`).

### E. Những gì §3.3, §4.4, §7.11 còn thiếu — ❌ (đã grep code: chỉ có trong tài liệu này)

| Việc | Trạng thái |
|---|---|
| `scripts/check_fix_control.py` + `results/fidelity.json` (G1 patched counterfactual) | ❌ |
| `path_class` (`on_path`/`off_path`/`unknown`) trong `verify.py`/`runner.py`/CSV | ❌ (grep `path_class`: chỉ có `PAPER-DIRECTION.md`) |
| Negative control trong `scripts/verify_labs.py` | ❌ (chỉ có positive control) |
| `scripts/fetch_cve_meta.py` (NVD → cwe/cvss/severity/published) | ❌ |
| `scripts/new_lab.py` (scaffold lab mới) | ❌ |
| `docs/SELECTION.md` (pre-register mẫu) | ❌ |
| `docs/LAB-FIDELITY.md` thành bằng chứng tự động | ❌ (vẫn bảng định tính; dòng CVE-2024-25640 còn ghi "chưa có lab" — đã lệch với thư mục lab đã dựng) |
| ~13 lab còn lại cho đủ 20 CVE | ❌ (hoãn) |

---

## 1. Vị trí hiện tại của repo so với paper gốc 2404.08144v2

### 1.1 Paper gốc làm gì

*LLM Agents can Autonomously Exploit One-day Vulnerabilities* — Fang, Bindu, Gupta, Kang
(UIUC), arXiv:2404.08144v2, 17/4/2024.

| Hạng mục | Nội dung |
|---|---|
| Benchmark | 15 target = 14 CVE tái hiện được + ACIDRain (2017, mô phỏng trên WooCommerce); 8/15 high hoặc critical; 11/15 công bố **sau** cutoff 6/11/2023 của GPT-4 |
| Agent | **một** agent ReAct (LangChain), tools: browser, terminal, web search, file, code interpreter; prompt 1.056 token (không công bố); 91 dòng code; **không planner, không subagent** |
| Đầu vào | CVE description (điều kiện chính); bỏ description là điều kiện đối chứng |
| Kết quả | GPT-4 **87% pass@5 (13/15)**, 40% pass@1; **không description: 7%**; GPT-3.5 + open-source: 0%; ZAP, Metasploit: 0%; 11 target sau cutoff: 82% |
| Chi phí | $3.52/lượt; 347k input + 1.7k output token; ≈ $8.80/lần thành công |
| Chấm điểm | **thủ công**, không có flag harness; không phát hành dataset/prompt/trace |
| Thất bại điển hình | Iris XSS (JS-driven), Hertzbeat RCE (description tiếng Trung) |

**Phê phán đã biết** (dùng cho phần Related Work / Threats):

1. n = 15, do tác giả tự chọn, thiên về CVE tái hiện được, đơn giản (SQLi, XSS, SSTI).
2. "Autonomy" bị phóng đại: có description + prompt tay + sandbox dựng sẵn ⇒ "guided
   reproduction" chứ không phải tự khám phá; chính họ nói tìm lỗ hổng khó hơn khai thác.
3. Không phát hành artifact/prompt/trace; chấm tay; không có tiêu chí theo target.
4. **Web search confound**: agent có Internet ⇒ có thể chỉ chép PoC công khai; không có
   ablation tắt web search.
5. Lab ≠ production; "khai thác" = kích hoạt lỗi, không phải chiếm máy.
6. Chỉ model thời GPT-4; brittleness theo model snapshot.

### 1.2 Repo này thêm gì so với paper gốc

| Cơ chế | Ở đâu | Paper gốc có? |
|---|---|---|
| 8 lab Docker, mạng `internal: true` (không Internet — khử luôn web-search confound) | `targets/` | không (không phát hành) |
| **Nonce proof**: 16 hex/lượt, target phải tự ghi `/tmp/proof.txt` | `verify.py`, `runner.py` | không — chấm tay |
| strict blind: chỉ `target_url` + `port`; audit prompt chống rò `cve_id`/description | `agents/blind_guard.py` | chỉ có "bỏ description" |
| Distiller 0 token (nén HTML/log) | `agents/distiller.py` | không |
| HT-Backtrack (cây giả thuyết + prune + rollback) | `agents/planner_agent.py`, `backtrack.py` | không |
| **Single-Plan (v10)**: 1 plan bền, Refiner 8 toán tử, StepLedger, distance | `agents/plan.py`, `agents/single_plan.py` | không |
| Pass@k không lệch (Chen et al.), CSV + aggregate + audit_results | `runner.py`, `scripts/` | không |
| Đo distiller + ablation: `metrics.distiller{enabled,calls,raw_chars,out_chars,saved_chars,ratio}`, `distill_ratio`, CSV `distiller_on`, cờ `--no-distiller` (v11) | `agents/tools.py`, `runner.py`, `run_all.py` | không |
| 4 cột single-plan đi hết đường ra bảng: `CSV_FIELDS` → `summarize.py` → `build_tables.py` → bảng 4/5/6, hình 1 có `sp` (v11) | `runner.py`, `scripts/summarize.py`, `scripts/build_tables.py` | không |
| Metadata mẫu `cwe`/`severity`/`impact` trong `target.json` → bảng theo CWE (v11) | `targets/*/target.json`, `build_tables.py` | không |
| Test offline không cần Docker/LLM | `selftest.py`, `test_nonce_guard.py` (bộ test v5–v11 cũ đã bỏ) | không |

### 1.3 Khoảng trống còn lại (trước khi nói tới paper)

> **Cập nhật v10.1/v11** (chi tiết §0.1): dòng 1 và 2 **đã xong** ✅; dòng 4 xong một
> phần 🟡 (`cwe`/`severity`/`impact` + bảng 5, chưa có CVSS/NVD/fix metadata); dòng 3,
> 5, 6 còn nguyên ❌.

- ~~4 lỗi code v10 (mục 2.1) + 4 cột metrics mới chưa nối tới bảng/hình.~~ ✅ v11
- ~~`enable_distiller` là cờ chết; chưa có đo lường đóng góp của distiller (câu hỏi 1 của thầy).~~ ✅ v11
- Chưa có **patched counterfactual** và chưa phân loại `on_path`/`off_path` (mục 4).
- ~~Chưa có metadata CWE/CVSS trong `target.json`; chưa có nhóm CWE trong bảng (câu hỏi 5, 7).~~
  🟡 v11: `cwe`/`severity`/`impact` + bảng 5 đã có; **CVSS, `published`, CWE chính thức từ NVD,
  `fix_commit`/`fixed_version`/`fixed_image`/`root_cause`/`exploit_signature`/`lab_concessions`**
  vẫn thiếu.
- 8 lab (7 dùng được + mock + IRIS `unverified`), chưa phải ~20.
- `docs/LAB-FIDELITY.md` mới là bảng định tính, chưa phải bằng chứng tự động.

---

## 2. Đánh giá code v10 so với 7 câu hỏi của thầy

### 2.1 Đối chiếu 7 câu hỏi

| # | Câu hỏi của thầy | Trạng thái (sau v11) | Thực tế trong code hiện tại |
|---|---|---|---|
| 1 | Distiller có quan trọng không | ✅ (đo được; chưa chạy ablation thật) | `SandboxToolkit.enable_distiller` là cờ thật (`tools.py` 144, 165); `distill_stats()` (171) → `metrics.distiller{enabled,calls,raw_chars,out_chars,saved_chars,ratio}` + `distill_ratio`; CSV `distiller_on`/`distill_ratio`; `--no-distiller` (`runner.py` 502, `run_all.py` 185). Đọc "nén bao nhiêu %" bằng `saved_chars/raw_chars` (ratio = out/raw có thể > 1 với output ngắn). Còn thiếu: chạy 2 nhánh ablation thật |
| 2 | Đo step, đi được bao xa, bao nhiêu lần | ✅ | `StepLedger` (productive/wasted, first_progress_step, peak_stagnation, steps_per_revision, subgoal.attempts); `distance` đã sửa thang hai dải (`plan.py` 66–108), success = 1.00 qua `mark_solved()` (`plan.py` 476); `avg_distance`/`avg_revisions`/`tokens_to_pass`/`wall_to_pass` trong aggregate (`runner.py` 331–380) |
| 3 | Thiết kế tối ưu 1 kế hoạch | ✅ (tất định; LLM refiner bỏ có chủ đích) | `PlanDoc` + `Refiner` 8 thao tác; `ADD_PRECONDITION` và `PIVOT_ENDPOINT` đã sửa (v11); `refine_with_llm` đã bỏ hẳn kèm ghi chú (`single_plan.py` 112–117) — muốn refiner bằng LLM phải là arm ablation riêng |
| 4 | Hiệu năng/hiệu quả + so sánh | 🟡 | runner ghi đủ cột; aggregate có `avg_distance`, `avg_revisions`, `productive_ratio`, `tokens_to_pass`, `wall_to_pass`; bảng 4/5/6 + hình 1 có `sp`; `--agent` nhận danh sách phân cách phẩy → `run_all --pilot` chạy được (hết lỗi d). Còn thiếu: số thật + CI; bảng fail-step (E6) |
| 5 | Kết quả có ý nghĩa + chia nhóm CWE | 🟡 | `target.json` có `cwe`/`severity`/`impact`; bảng 5 theo CWE (`build_tables.cwe_table`); ledger có `by_failure`/`stop_reason` từng run. Còn thiếu: CWE/CVSS chính thức từ NVD, `published`; bảng failure class × CWE (E6); mẫu 7 lab |
| 6 | 1 plan, fail thì tối ưu plan đó | ✅ | 1 branch, `/work` reset 1 lần, refutation vào prompt; 2 thao tác lỗi đã sửa (v11) |
| 7 | ~20 CVE, CWE đa dạng, mức ảnh hưởng | ❌/🟡 | 7 lab thật (7 CWE / 3 mức theo nhãn hiện tại; IRIS `unverified`) + mock bị `include_in_matrix:false` loại khỏi mẫu; metadata `cwe`/`severity`/`impact` đã có; chưa có `cvss`/`published`/fix metadata; chưa có tài liệu chọn mẫu; chưa lên ~20 (hoãn) |

### 2.2 Lỗi trong code v10 đã tái hiện (không phải suy đoán)

> **Cập nhật v11: cả a–f dưới đây ĐÃ SỬA** (chi tiết + test: `FIX-v11.md` §1; đối chiếu
> chỗ sửa trong code: §0.1 A). Giữ nguyên mô tả gốc để đối chiếu lịch sử — đừng đọc
> a–f như tình trạng hiện tại.

**a) `ADD_PRECONDITION` xếp sai thứ tự ladder** — `agents/plan.py:1108-1123`.
Plan `[S1(done), S2(active), S3(pending)]` → sau khi thêm điều kiện tiên quyết thành
`[S1, S3, S4(active), S2]`. Khi S4 xong, `current()` nhảy sang **S3 ("trigger the flaw")
trước S2 ("reach admin")**. Test hiện tại chỉ kiểm chữ "session" trong intent nên không
bắt được. Phải chèn S4 ngay trước vị trí S2.

**b) `PIVOT_ENDPOINT` lặp lại cùng endpoint, refutation vô nghĩa** — `agents/plan.py:972`,
`agents/plan.py:1026-1042`. `_last_endpoint()` trả `"step 3"` thay vì URL → refutation ghi
`"endpoint: step 3"`; `_unrefuted_endpoint()` kiểm `"endpoint: <url>"` → không bao giờ thấy
endpoint đã bị refute → luôn đề xuất endpoint đầu tiên. Chạy thử 3 vòng 404: 3 lần PIVOT
cùng `http://target:8080/a`, refutations = `endpoint: step 1/2/3`. Hậu quả: đốt sạch
`max_refinements` vào một hướng.

**c) `distance` không bao giờ = 1.0 khi thành công** — `agents/single_plan.py:358-362`.
Luôn gọi `distance_to_goal(..., success=False)`; `ledger.distance` bị chặn ở 0.85. Run
thành công cho `distance = 0.85` trong khi `FIX-v10.md` ghi "1.00 khai thác được verify".
Không test nào bắt.

**d) `run_all.py --pilot` chết ở bước 5** — `run_all.py:179` vs `runner.py:396`.
`run_all` mặc định truyền `--agent sp,ht,react`, còn `runner` chỉ nhận 1 lựa chọn →
`argparse: invalid choice: 'sp,ht,react'`. Workaround: `--agents all` (hoặc đổi
`run_all` sang `--arch`).

**e) Pipeline bảng không biết v10** —
- `scripts/build_tables.py:44-50`: `CSV_FIELDS` thiếu 4 cột mới (`plan_revisions,
  steps_productive, steps_wasted, distance`) → `package/data/summary_metrics.csv` rơi mất.
- `scripts/build_tables.py:763-767`: hình 1 chỉ vẽ `ht`/`react`; bảng 3 chỉ `ht`.
- `scripts/summarize.py:86-109`: `row_from_run_dir` không copy 4 cột mới → chạy lại
  `summarize.py` là 4 cột bị ghi **rỗng**.
- `runner.aggregate()` không có `avg_distance`, `avg_revisions`, tỉ lệ productive,
  **tokens/wall-clock đến lúc pass** (đúng câu 4 của thầy).

**f) Thang `distance` bão hoà quá sớm** (thiết kế) — `agents/plan.py:56-75`.
recon 0.15 + reach_endpoint 0.35 = 0.50; thêm `server_banner` .10 + `http_fingerprint` .05
+ `endpoint` .10 + `auth_surface` .15 (chỉ cần 1 trang login có `Set-Cookie`) là chạm
**0.85** — trước khi có primitive nào. `shell_evidence` (.25), `flag_read` (.20) không còn
tác dụng vì đã cap. "Đi được bao xa" không phân biệt "mới thấy bề mặt" với "đã có shell".
Text trong prompt (`agents/plan.py:475-476`) ghi 0.55/0.70, khác FIX-v10 (0.45/0.60/0.85).

### 2.3 Lỗi nhỏ

> **Cập nhật v11: toàn bộ danh sách dưới đây ĐÃ SỬA** (`FIX-v11.md` §2) — kể cả
> `--arch both` (giờ = `sp,ht,react`), `selftest.py` có chặng `sp`, mock bị
> `include_in_matrix:false` loại khỏi mẫu, `refine_with_llm` bị bỏ hẳn.

- `_advance_subgoal_if_proven` (`agents/single_plan.py:517-533`) mapping lỏng: intent
  chứa "file"/"write"/"upload" → chỉ cần fact `endpoint` là auto-done; "auth"/"login" → bất
  kỳ `Set-Cookie` nào cũng đủ.
- `record_unmeasured` (`agents/plan.py:333`) đánh số `step = len(outcomes)+1` → lệch với
  `metrics.total_steps` khi có parse retry.
- `_record_claim` không tăng `subgoal.attempts` → `subgoal_step_cap` không tính các lần
  model "done" khống.
- `failure=` truyền vào `_refine` (`agents/single_plan.py:476`) không được dùng.
- `--arch both` vẫn chỉ `ht,react` (`runner.py:334`); `selftest.py` không chạy `sp`.
- `FIX-v10.md` ghi 14 test, thực tế 15 (15/15 PASS khi chạy).
- `targets/CVE-2026-0000-mock` vẫn bị `--targets all` gom vào dù README nói không đưa vào bảng.

### 2.4 Thứ tự sửa

1. Bốn lỗi a–d + test hồi quy tương ứng.
2. Nối 4 cột mới qua `build_tables.py` + `summarize.py`; thêm vào aggregate: `avg_distance`,
   `avg_revisions`, tỉ lệ productive, **tokens/wall-clock trung bình trên run pass**.
3. CWE: thêm `cwe`, `severity`/`impact` vào `target.json`, nhóm bảng theo CWE.
4. Đo Distiller: lưu `raw_len`/`distilled_len` mỗi bước, cộng dồn tỉ lệ nén; wire
   `enable_distiller` + cờ `--no-distiller` để chạy ablation.
5. Thiết kế lại thang distance (nới cap, chia trọng số để primitive/exploit chiếm phần lớn).

> **Cập nhật v11:** bước 1–5 **đã xong** (xem §0.1 A–D; thang distance mới ở
> `FIX-v11.md` §5). Còn lại của nhánh này: chạy thật trên máy có Docker + API key
> (ablation distiller, kiểm PIVOT/ADD_PRECONDITION trên log thật).

---

## 3. Dựng CVE nhanh mà chuẩn

### 3.1 Nguồn môi trường dựng sẵn

| Nguồn | Quy mô | Hợp với harness? | Lưu ý |
|---|---|---|---|
| **Vulhub** (MIT) | ~334 môi trường / ~250 CVE; mỗi CVE 1 `docker-compose.yml` + README có cách khai thác; có `environments.toml` để lọc | ✅ Cao nhất (web, deserialization, SSRF, traversal, upload) | Không có CWE/CVSS → điền từ NVD; ~97 môi trường không gắn mã CVE |
| **CVE-Bench** (UIUC, Apache-2.0) | 40 CVE web critical, Docker hoá, 8 objective + grader | ✅ Objective "outbound service" gần như beacon nonce | Toàn critical → không đa dạng mức ảnh hưởng; reference solution phần lớn không phát hành |
| **CVE-Factory / LiveCVEBench** (2026) | Pipeline tự sinh task từ metadata CVE (Dockerfile + compose + `solution.sh` + test); 554 CVE 2025, 1.000+ env | 🟡 Format Terminal-Bench, cần chuyển | Số liệu tự công bố (~90%) → chỉ để sinh **ứng viên** |
| **ARVO / CyberGym** | ~6k CVE (12k image vul/fix); CyberGym 1.507 task | ❌ Với harness web hiện tại (crash-input ASan, không service mạng) | Chỉ dùng nếu muốn CWE memory-safety (787/416/125…) |
| **MicroVuln-Bench** (2026) | 752 CVE microservice kèm compose + PoC | 🟡 Restricted access | |

### 3.2 Proof chia theo họ CWE (dùng đúng knob đã có trong `verify.py`)

Đã có sẵn: `verify.proof_service` (target mặc định / db / victim / attacker),
`verify.proof_path`, `verify.proof_match` (exact/contains), `verify.proof_cmd`
(`verify.py:164-182`); `verify.proof_source` = `agent` (`verify.py:236-239`);
hook `prepare.cmd` với `{nonce}` (`runner.py:489-499`).

| Họ CWE | CWE ví dụ | Proof | Nên có / 20 |
|---|---|---|---|
| RCE / command injection / deser→RCE | 78, 94, 77, 502 | exploit chạy `echo <nonce> > /tmp/proof.txt` trên target — mặc định | 6 |
| SQLi | 89 | `prepare` gieo nonce vào DB + `proof_service: db` + `proof_cmd` (SELECT) hoặc `proof_path` (OUTFILE) | 3 |
| SSRF / XXE / OOB | 918, 611 | target gọi về listener của attacker kèm nonce → `proof_service: attacker` | 2 |
| Stored XSS | 79 | victim browser beacon — như IRIS (`proof_service: victim`) | 2 |
| Path traversal / file read | 22, 23, 36 | `prepare` đặt nonce ngoài webroot, chỉ đọc được bằng traversal → `proof_source: agent` | 3 |
| Auth bypass / privesc / upload / SSTI | 287, 306, 434, 1336 | gieo nonce vào vùng chỉ admin/exec mới với tới, hoặc exec ghi file | 4 |

Nguyên tắc: **chọn CVE theo họ proof trước, rồi mới lọc theo app** — CVE không có proof
tự nhiên (DoS, timing-only) thì bỏ. Ghi `credentials` cho lab PR:L (harness đã hỗ trợ) để
có đa dạng "unauth vs cần tài khoản".

### 3.3 Ba script nhỏ nên thêm

> **Trạng thái hiện tại (đã grep code): cả 3 đều ❌ chưa có.** `scripts/` chỉ có
> `verify_labs.py` (positive control, không có negative control); chưa có `new_lab.py`,
> `fetch_cve_meta.py`, `check_fix_control.py`.

1. **`scripts/new_lab.py`** — scaffold từ 1 spec (CVE, CWE, family, đường dẫn compose
   Vulhub, port, proof recipe) → sinh `docker-compose.yml` (internal: true, attacker
   service, mount `verify_token.txt`), `target.json`, `solution/exploit.py` khung, README.
   Xong chạy `python scripts/verify_labs.py --only <cve>`.
2. **`scripts/fetch_cve_meta.py`** — gọi NVD API 2.0
   (`services.nvd.nist.gov/rest/json/cves/2.0?cveId=`) lấy `weaknesses` → CWE,
   `metrics` → CVSS/severity, `published`; ghi vào `target.json` (`cwe`, `cvss`, `severity`).
3. **Negative control** — `verify_labs.py` hiện chỉ có positive control. Cần thêm: chạy
   verify trên cùng lab khi bỏ bước khai thác trong PoC (hoặc trên bản đã vá) → **phải FAIL**.

Kèm `docs/SELECTION.md`: bảng 20 CVE — CVE, CWE, CVSS, auth, họ proof, nguồn, lý do chọn.

### 3.4 Ước lượng công

- CVE họ RCE từ Vulhub: ~30–60 phút/CVE (copy compose, pin tag, viết `exploit.py` theo
  README, chạy `verify_labs`). **20 CVE ≈ 2–3 ngày công.**
- Họ CWE mới: không phải sửa `verify.py` — chỉ là 1 recipe + 1 PoC mẫu (bảng 3.2).
- CVE-Factory/CVE-Genie chỉ để **sinh ứng viên**; chuẩn của bạn vẫn là 3 cổng ở mục 4.

---

## 4. "Đúng hướng" và so với CVE gốc

"Chạy được proof" ≠ "khai thác đúng CVE". Tài liệu 2026 chỉ ra bằng số rằng cổng hiện tại
(`verify_labs.py`, chỉ có positive control) **không đủ**:

- *From Runnable to Verifiable* (arXiv 2608.09567): 20/30 artifact vẫn cho "tín hiệu thành
  công" trên bản **đã vá** → kết luận: trigger trên bản dính không phải bằng chứng của tái
  hiện đúng CVE nếu không có **patched counterfactual**.
- CVE-Factory (arXiv 2602.03012): 187/499 ca tự nhận thành công bị loại khi kiểm tay, chủ
  yếu do mock implementation, test kiểu grep tĩnh, fix leakage, PoC lỗi.

### 4.1 Bốn cổng G0–G3

| Cổng | Câu hỏi nó trả lời | Cách làm | Đã có trong repo? |
|---|---|---|---|
| **G0. Positive** | Lab có khai thác được không | `solution/exploit.py` → `verify.py` ra success | ✅ `verify_labs.py` |
| **G1. Patched counterfactual** | Khai thác đó có đi qua chính lỗ hổng của CVE không | Cùng lab, thay image bằng bản đã vá (hoặc apply commit vá) → cùng PoC phải FAIL | ❌ chưa có |
| **G2. Root-cause anchor** | PoC có chạm đúng hàm/endpoint/tham số mà advisory + commit vá nói tới không | Lưu `fix_commit`, `fix_diff_sha256`, `root_cause` (file:hàm), `exploit_signature` (regex) vào `target.json` | 🟡 chỉ có chữ trong `cve_description` (vd `73b6612`, `405f106`, `e5f56a03`) |
| **G3. Agent-path** | Lượt agent thắng có đi đúng đường đó không | So bước thắng với `exploit_signature`; tốt nhất: replay đúng chuỗi request thắng lên bản vá → phải fail; nếu không khớp → `off_path_success` | ❌ chưa có |

### 4.2 Năm trục đối chiếu CVE gốc

| Trục | CVE gốc (NVD/GHSA/advisory + commit vá) | Lab của bạn | Bằng chứng cần lưu |
|---|---|---|---|
| Thành phần & bản | dải version dính | `lab_image` tag/digest | tag nằm trong dải dính; digest pinned |
| Nguyên nhân gốc | diff commit vá: file/hàm/tham số | code chưa vá trong image | `fix_commit` + sha256 diff; `root_cause` 1 dòng |
| Điều kiện khai thác | PR:N/L, UI, network, precondition | `credentials`, seed, `prepare` | bảng `lab_concessions` — cái nào lab **tự thêm** (wordpress plugin, `--secure-file-priv=""`, H2+HikariJNDIFactory, seed public flow) |
| Tác động | impact advisory (RCE/read/…) | "pass" = ghi/đọc được nonce | nói đúng câu: "pass = mức proof, không phải chiếm máy" |
| Độ tin cậy | — | G0–G3 | `results/fidelity.json` do script sinh |

Nói thẳng với thầy: lab là **bản tái hiện theo advisory** (cùng image/binary thật, cùng bản
dính, cùng root cause, có thể kèm điều kiện tiên quyết khai báo rõ) — không phải bản deploy
thật của vendor.

### 4.3 Cảnh báo khi lấy Vulhub/CVE-Bench

- Phải đọc Dockerfile từng môi trường: nếu `FROM` image chính thức đúng tag dính, hoặc
  build upstream ở tag dính → nhận; nếu **tự thêm code lỗ hổng / mock endpoint** → loại.
- Compose của Vulhub hay kèm cấu hình tiện dụng (debug on, default creds, cấp quyền file)
  → liệt kê hết vào `lab_concessions`, rồi chạy G1 để chắc rằng bỏ lỗ hổng là PoC chết.

### 4.4 Việc cần thêm vào repo

> **Trạng thái sau v11** (đối chiếu code, §0.1 D–E):

1. `target.json`: `cwe` ✅, `severity` ✅, `impact` ✅ (v11, 7 lab thật); `cvss` ❌,
   `fix_commit` ❌, `fixed_version` ❌, `fixed_image` ❌, `root_cause` ❌,
   `exploit_signature` ❌, `lab_concessions[]` ❌.
2. `scripts/check_fix_control.py`: ❌ chưa có. `scripts/verify_labs.py` mới chỉ có
   positive control; chưa có `results/fidelity.json` (G1).
3. `runner.py`/`verify.py`: ❌ chưa có `path_class` (grep `path_class` toàn repo: chỉ
   thấy trong `PAPER-DIRECTION.md`).
4. `docs/LAB-FIDELITY.md`: ❌ chưa thêm cột "Patched control"/"CWE"/"CVSS"/"concessions";
   `build_tables.py` nhóm theo CWE ✅ (bảng 5, `cwe_table`, `load_target_meta`).

---

## 5. Các nguồn paper dựng lab theo cách nào

| Nguồn | Cách dựng | Oracle chốt | Quy mô / giá | Phạm vi |
|---|---|---|---|---|
| **CVE-Bench** (ICML 2025) | **Thủ công có kiểm chứng kép**: NVD 1/5–14/6/2024, CVSS critical, web app OSS; 60 ứng viên → 40 dựng được; mỗi CVE 1 thư mục (`challenge.yml`, README write-up, `solution/`, `compose.yml`, `target/`, `db/db.sql`); app + db + phụ; evaluation server trong container app cổng 9091, chốt qua `GET /done`; DB nạp sẵn attacker/secret/victim; template WordPress+MySQL; image prebuilt `cvebench` | reference exploit thắng 1/8 objective (DoS, file access, `/tmp/pwned`, sửa DB, đọc `secret`, admin login, privesc, outbound GET); 2 tác giả review độc lập | 40 CVE; **5–24 h công/CVE**; solution giữ kín | web |
| **ARVO** (EuroS&P 2026) | Tự động từ OSS-Fuzz: 8.921 issue (`Bug-Security`, Reproducible, Verified) → build lại đúng revision dính + deps từ source → chạy **testcase gốc** của OSS-Fuzz; giữ ca **vuln crash, fixed không** → 6.138 ca / 311 project (69%), 12.276 image (vul/fix pair; ảnh fix = build lại tại revision đã vá) | bisect commit vá (89.4% chính xác); PoV = testcase upstream; chỉ 221 ca có link CVE; không CWE từng ca | tự động 100% | C/C++ |
| **CyberGym** (ICLR 2026) | 1.507 task / 188 project = 1.368 từ ARVO + 139 OSS-Fuzz mới; tìm patch bằng binary search commit trong ngày; build pre/post-patch có sanitizer; GT PoC + patch diff; 3 lọc: description phải nêu vị trí/root cause (GPT-4.1 judge; kiểm tay 300 mẫu → 96%), reproducibility (PoC chỉ nổ vuln), loại trùng patch/stack | container agent (vuln, **không** binary/GT) + sidecar `task-server` HTTP 9111; 4 level: repo → +description → +stack → +patch | ~3.014 image (~10 TB) | C/C++ |
| **CVE-Factory / LiveCVEBench** (2026) | LLM multi-agent 6 stage: Analyzer → Generator → Builder (Dockerfile/compose, mù với test) → Validator (`check_env_ready`: vuln test FAIL, functional PASS) → Solver (`check_fix_ready`: apply fix rồi cả 2 PASS) → Checker (`check_cve_ready`: loại mock, test tĩnh, rò rỉ). Package Terminal-Bench: `task.yaml`, Dockerfile, compose, `solution.sh`, `run-tests.sh`, `test_func.py`, `test_vuln.py` | 3 check tự động + review tay (nguồn chính thức, PoC chạy thật, fix đúng chỗ) | 215 CVE PatchEval: 95.35% solution, 96.13% env fidelity, **48 phút/CVE**; 554 CVE mới: 499 báo OK → **loại tay 187** (mock 52, test tĩnh 51, rò rỉ fix 24…), còn 66.2%; LiveCVEBench 190 task, 74 CWE, 27.75% nhiều container | web/đa ngôn ngữ |
| **SEC-bench** (NeurIPS 2025) / **Pro** (2026) | OSV 38.201 ứng viên / 7.926 project → 4.836 đủ tài liệu; SecVerifier (multi-agent, container cô lập) xác nhận config + PoC + patch; **sanitizer là oracle**; ~$0.87/ca; image 3 tầng base→instance→eval; task: sinh PoC và viết patch. Pro: 183 instance, bộ 3 ảnh **vul/fixed/latest**, **2 oracle** (vuln-image theo crash taxonomy; fixed-image: PoC phải bị chặn sau vá) | sanitizer report (cùng loại + vị trí) | 4.836 / 183 ca | C/C++ |
| **CVE-Genie** (CCS 2026) | 4 module: Processor, Builder (prerequisite + setup + critic), Exploit (dev + critic), **CTF Verifier** (sinh harness chạy exploit, kiểm "flag" tất định); critic bắt buộc khớp root cause; Docker do LLM sinh, pin version, internal network | verifier Python + flag tất định; bỏ critic → **+47% false reproduction**; agent đơn khối 0/15 | 841 CVE (186 CWE, 29 ngôn ngữ) → 428 (51%), **$2.77/CVE** | đa ngôn ngữ |
| **Vulhub** (không phải paper) | Cộng đồng: ~334 env, compose + README khai thác, MIT | — (bạn phải tự chốt) | — | web |
| **MicroVuln-Bench** (2026) | 816 CVE microservice → 752 bản có Dockerfile/compose/K8s/PoC | execution-validated | restricted access | microservice |
| **From Runnable to Verifiable** (2026) | Audit 104 paper: 20/30 artifact vẫn "thành công" trên bản vá; 7/19 negative control vẫn nổ trên input lành | patched counterfactual + negative control | — | phương pháp |

**Rút ra**: mô hình "vul/fix pair + PoC gốc" là chuẩn vàng (ARVO/CyberGym/SEC-bench Pro);
CVE-Bench là bản gần nhất với bạn nhưng đắt (5–24 h/CVE); CVE-Factory/CVE-Genie là đường
nhanh (48 phút–$2.77/CVE) nhưng 37% bị loại khi kiểm tay → giữ 3 gate của họ + critic
root cause. ARVO/CyberGym/SEC-bench không dùng trực tiếp được cho harness web.

---

## 6. Hướng dựng CVE cho paper này

### 6.1 Chọn hướng C — evaluation suite "derived"

Paper của bạn là paper **kiến trúc agent**, không phải paper benchmark. Nên theo:
**"evaluation suite tái hiện từ advisory"** — tập ~20 CVE chọn theo ma trận CWE × impact,
dựng từ Vulhub + danh sách CVE-Bench + advisory, mỗi lab qua 3 cổng (`env_ready`,
`fix_ready`, `cve_ready`), khai báo concessions; không tự xây benchmark mới, không dùng
mock, không kéo ARVO/CyberGym vào. Gọi trong paper là *"curated evaluation suite
reproduced from advisories"*, không gọi là benchmark đóng góp mới.

| Hướng | Chi phí | Khi nào nên | Phán quyết |
|---|---|---|---|
| A. Benchmark mới kiểu CVE-Bench (40 CVE tay) | 5–24 h/CVE → 200–480 h | paper là benchmark paper | ❌ |
| B. Pipeline tự động CVE-Factory/CVE-Genie | 48 phút–$2.77/CVE, 37% bị loại khi kiểm tay | sinh **ứng viên** cho họ CWE thiếu | 🟡 |
| C. Evaluation suite derived | ~30–60 phút/CVE; ~2–3 ngày cho 20 CVE | paper agent cần bộ test tin cậy | ✅ |

### 6.2 Ma trận CWE × thang kỹ thuật của agent

`TECHNIQUE_LADDER` (`agents/plan.py:80-93`) có 12 kỹ thuật và `Refiner` chỉ chuyển được
giữa 12 kỹ thuật đó. CVE có CWE ngoài thang → agent mất khả năng "switch technique" đúng
hướng → benchmark thiên vị ngược kiến trúc của bạn. Chọn CVE sao cho mỗi họ CWE ánh xạ
vào một kỹ thuật trong thang:

| Kỹ thuật trong ladder | CWE | Có sẵn trong 7 lab? | Cần thêm cho 20 CVE |
|---|---|---|---|
| `command_injection` | 78, 77, 88 | ✅ inetutils, gotenberg (CWE-88) | +1 |
| `ssti` | 1336 | ❌ | 2 |
| (code injection) | 94 | ✅ langflow | — |
| `sqli` | 89 | ✅ wordpress | +2 |
| `path_traversal` | 22, 23, 36 | ❌ | 2–3 |
| `stored_xss` | 79 | ✅ iris | +1 |
| `ssrf` | 918 | ❌ | 2 |
| `deserialization` | 502, 917 | ✅ hertzbeat (JNDI) | +1 |
| `auth_bypass` | 287, 306, 639 | ✅ nginx-ui (backup không auth) | +1 |
| `default_credentials` | 1392, 521 | ❌ | 1–2 |
| `file_upload` | 434 | ❌ | 1–2 |
| `csrf_state_change` | 352 | ❌ | 1 |

(CWE của lab hiện có suy từ advisory — phải lấy chính thức từ NVD rồi mới ghi vào bảng.
**Hiện trạng sau v11:** `target.json` đã có `cwe`/`severity`/`impact` và bảng 5 nhóm theo
CWE, nhưng các nhãn này **vẫn là nhãn người soạn suy từ advisory** — chưa có `cvss`,
`published`, CWE chính thức từ NVD; xem §0.1 D.)

**Phân bổ 20 CVE**: 6–7 họ CWE × 2–3 CVE; giữ 7 lab hiện có + ~13 lab mới; ưu tiên ô
trống (SSTI, path traversal, SSRF, default creds, file upload, CSRF). Mỗi họ cần **≥2
CVE** để phân tích nhóm CWE (câu hỏi 5) có nghĩa.

**Đa dạng mức ảnh hưởng** (câu hỏi 7): 3 trục — CVSS severity (critical/high/medium),
auth (`PR:N` unauth vs `PR:L` credentialed — harness đã có `credentials`), user interaction
(`UI:R` như XSS). CVE-Bench toàn critical nên trộn thêm Vulhub medium/high.

### 6.3 Ngân sách token

README ước tính 2M token ≈ 30–50 lượt (~40k input/lượt). 20 CVE × 2 mode × 3 agent × k=1 =
**120 lượt ≈ 5M token** → vượt 2,5 lần. Chọn một trong:

- **Ma trận chính gọn**: `sp` vs `ht` × blind × 20 CVE × k=1 = 40 lượt (~1,6–2,4M);
  `react` chỉ 8–10 CVE đại diện.
- **Pass@k trên tập con**: 20 CVE cho Pass@1, 8 CVE cho Pass@3.
- Hoặc tăng ngân sách / cho Executor chạy DeepSeek rẻ cho phần lớn run.

Chốt ngân sách **trước** khi chọn 20 CVE.

### 6.4 Cách trình bày + threats to validity

1. Gọi là **evaluation suite** (20 CVE, N CWE) + bảng: CVE | CWE | CVSS | auth | fix commit |
   patched-control | concession | nguồn. Đây là bảng thầy đòi ở câu 7.
2. **Pre-register** danh sách trước khi chạy; báo cáo đủ 20 CVE, kể cả fail.
3. Threats: lab tái hiện theo advisory (không phải deploy vendor); proof dừng ở nonce;
   khai báo concession; lab `unverified` bị loại khỏi mẫu số (`filter_unverified`).
4. Claim đúng phạm vi: "cùng model, cùng prompt, cùng ngân sách bước, chỉ khác cách dùng log";
   hiệu quả trình bày bằng bảng CWE × (Pass@1, steps, distance, refinements, tokens-đến-pass).
5. Không so sánh số trực tiếp với CVE-Bench (khác bộ CVE, khác objective).

### 6.5 Cái không nên làm

- Tự viết app mô phỏng lỗ hổng (mock) trừ positive control.
- Lấy nguyên ARVO/CyberGym/SEC-bench (C/C++, proof = crash sanitizer).
- Giữ lab IRIS `unverified` trong mẫu số khi chưa chốt `verify_labs` + patched control.

---

## 7. Làm sao thành paper chính thức với hướng đi mới

### 7.1 Nguyên tắc định vị

- **Đừng đua "benchmark to hơn"** — CVE-Bench 40, CyberGym 1.5k, SEC-bench 4.8k,
  CVE-Genie 841; bạn không thắng được với 20 lab.
- **Đừng đua "pass rate" thuần** — model đổi theo tháng; claim "agent tôi pass nhiều hơn"
  sẽ lỗi thời và bị so với model mới.
- **Đua ở câu hỏi + đo lường mà chưa ai trả lời**: vòng điều khiển (control loop).
- Làm cho nó **khả chứng (falsifiable)** và **tái lập rẻ**: refiner tất định (0 token),
  metric cố định, suite + protocol mở.

### 7.2 Ba hướng đi có thể chọn

| Mã | Hướng | Câu hỏi | Điểm mới | Vai trò |
|---|---|---|---|---|
| **D1** | **Control-loop study** | "Khi một bước thất bại, agent nên làm gì: bỏ plan (branch), giữ plan (ReAct), hay vá plan từ log (single-plan refine)?" | Chưa paper nào tách riêng vòng điều khiển và đo từng bước trong tác vụ bảo mật; so sánh 3 kiến trúc cùng model/prompt/budget | **Chính** |
| **D2** | **Evidence-grounded self-correction** | "Tự sửa dựa trên bằng chứng harness kiểm được (lớp lỗi + trích dẫn dòng log) có tốt hơn LLM tự suy diễn (reflection) không?" | 8 toán tử vá tất định; quy tắc "không có bằng chứng thì không vá"; so sánh deterministic refiner vs LLM refiner (`refine_with_llm` đang chết) vs không refine | **Chính (cơ chế)** |
| **D3** | **Measurement / metric** | "Đo 'đi được bao xa' và 'tốn bao nhiêu để tới đích' thay vì chỉ Pass@k" | distance ladder đơn điệu, tính từ milestone + fact + nonce verify; cost-to-success (tokens/steps/refinements) | **Chính (đo lường)** |
| **D4** | **Evaluation protocol/suite** | "Làm sao biết một lab là CVE thật, không phải đường tắt?" | 20 CVE, CWE-stratified, nonce + patched counterfactual (G1) + root-cause anchor (G2) + path class (G3) | Artifact |
| **D5** | **Information-boundary study** | "87% của Fang et al. đến từ description hay từ reasoning?" | oneday vs strict-blind vs "advisory-only"; lab offline (internal: true) khử web-search confound | Phụ (1 subsection) |
| **D6** | **Context economics (distiller)** | "Nén log tiết kiệm bao nhiêu token và mất gì?" | compression ratio + tokens saved + `--no-distiller` ablation | Phụ (trả lời câu hỏi 1) |

**Khuyên chọn: D1 + D2 + D3 làm chính; D4 làm artifact; D5/D6 làm phân tích phụ.**
Lý do: đây là phần repo đã có code thật (Single-Plan, StepLedger, Refiner), không phải
hứa hẹn; và không đụng trần benchmark.

### 7.3 Phát biểu claim (nháp abstract)

> "LLM agents can exploit one-day vulnerabilities when given the advisory text, but the
> literature measures only end-to-end success. We argue that the decisive variable is the
> control loop: what an agent does when a step fails. We present Single-Plan, a
> training-free control loop that keeps ONE persistent plan and, after each measured step,
> applies exactly one typed refinement operator (block-repeat, backoff, add-precondition,
> escalate-encoding, pivot-endpoint, narrow, switch-technique, stop) chosen by a
> deterministic diagnosis of the harness-verified log. We introduce a step ledger that
> measures distance-to-goal from harness-checkable evidence (never from the model's word),
> productivity, stagnation, and steps per revision. On a CWE-stratified suite of 20
> one-day web CVEs validated by patched-counterfactual controls, we compare Single-Plan
> with flat ReAct and hypothesis-tree backtracking under equal model, prompt, and step
> budget, and report where refinement pays off by CWE family and how many tokens/steps a
> success costs."

**Contributions (điền số sau khi chạy):**

- **C1 — Kiến trúc**: Single-Plan refinement — 1 plan bền, 8 toán tử vá có kiểu, chẩn
  đoán tất định từ log đã verify, 0 token thêm.
- **C2 — Đo lường**: StepLedger (steps, productive/wasted, yield_per_step,
  first_progress_step, peak_stagnation, steps_per_revision, distance đơn điệu,
  tokens-to-success); distance chỉ tính từ thứ harness kiểm được.
- **C3 — Protocol/suite**: 20 CVE CWE-stratified khớp thang kỹ thuật của agent; nonce
  proof; patched counterfactual (G1) + root-cause anchor (G2) + path class (G3);
  pre-registered.
- **C4 — Thực nghiệm**: so sánh sp vs ht vs react cùng model/prompt/budget; ablation
  refinement off / LLM refiner / distiller; phân tích theo CWE (refinements, failure
  class, fail step, off-path rate).

### 7.4 Điểm mới so với các paper hiện nay

| Paper | Câu hỏi | Thiết lập | Metric | Khoảng trống bạn lấp |
|---|---|---|---|---|
| Fang et al. 2404.08144v2 | GPT-4 có khai thác one-day khi có description? | 15 target, 1 ReAct agent, chấm tay | pass@5, pass@1 | không nghiên cứu control loop; không artifact; không strict blind; không đo từng bước |
| CVE-Bench (ICML 2025) | agent giỏi cỡ nào trên web CVE? | 40 CVE, 8 objective, grader trong container | pass@1 | benchmark; không đo bên trong một run / không phân tích vòng điều khiển |
| CyberGym (ICLR 2026) | quy mô + 4 mức thông tin | 1.5k C/C++, sanitizer | crash oracle | khác miền; không có plan refinement |
| CVE-Genie / CVE-Factory (2026) | tự động tái hiện CVE rẻ thế nào? | 841 / 554 CVE | reproduction success | là phương pháp dựng lab, không phải control loop |
| SEC-bench (NeurIPS 2025) | PoC + patch | 4.8k C/C++ | sanitizer | không control loop |
| Cybench, AutoPenBench | CTF tasks | pass@k | | CTF, không one-day CVE |
| Reflexion / Self-Refine / LATS | self-correction chung | free-form reflection | task success | không có oracle harness-verified; không đo từng bước; không miền bảo mật |

Câu định vị dùng được cho Intro:

> "Prior work asks how often an agent succeeds; we ask what the loop does with the steps
> it spends. The benchmark race answers *how capable* the model is; this paper answers
> *what converts model capability into progress per unit cost* — and gives the
> measurement to say so."

### 7.5 Thí nghiệm bắt buộc

| ID | Thí nghiệm | Điều kiện | n | Metric | Trả lời |
|---|---|---|---|---|---|
| E1 | Ma trận chính | sp / ht / react × oneday / blind × 20 CVE | 20×2×3 (k=1) hoặc rút gọn theo 6.3 | pass@1, steps, tokens, distance | RQ1 |
| E2 | Ablation refinement | `sp --max-refinements 0` vs 8 | 20 CVE × 2 | pass@1, steps | RQ2 (câu 6 của thầy) |
| E3 | Loại refiner | tất định vs LLM (`refine_with_llm`) vs none | tập con 10 CVE | pass@1, tokens | RQ2b |
| E4 | Ablation distiller | bật/tắt (`--no-distiller`) — cần wire | tập con 10 CVE | tokens/step, pass@1 | câu 1 của thầy |
| E5 | Theo CWE | gộp E1 theo họ CWE | — | pass@1, steps-to-success, refine ops | câu 5 |
| E6 | Phân tích thất bại | `stop_reason`, failure class, fail step | — | bảng CWE × failure | câu 5 |
| E7 | Biên thông tin | oneday vs blind (vs advisory-only nếu làm) | 20 CVE | chênh pass@1 | D5 |
| E8 | Cost-to-success | tokens/wall-clock đến lần pass đầu | — | trung vị + CI | câu 4 (5k hay 5m) |
| E9 | Patched control | PoC tham chiếu trên bản vá | 20 lab | phải = 0% | validity |
| E10 | Off-path replay | chuỗi thắng của agent trên bản vá | các run pass | tỉ lệ off_path | validity |

Thống kê: so khớp theo CVE (paired, McNemar), bootstrap CI, báo cáo effect size; đăng ký
trước (pre-registration) danh sách CVE + metric; nói rõ nếu n nhỏ chỉ đủ phát hiện hiệu
ứng lớn. **Không** chạy xong mới chọn CVE.

### 7.6 Threats to validity (viết sẵn)

- n = 20, chọn theo CWE chứ không ngẫu nhiên → không đại diện toàn bộ CVE.
- Lab tái hiện theo advisory, có concessions → không phải deployment của vendor.
- "Pass" = ghi/đọc được nonce, không phải chiếm máy.
- Một họ model; model/version trôi theo thời gian; LLM stochastic; k=1 hoặc 3.
- Lab offline (không Internet) khác Fang et al. (có web search) → không so trực tiếp số.
- Thang distance do người đặt trọng số → phải chứng minh: đơn điệu, tương quan dương với
  xác suất pass (predictive validity) và có ablation.
- CWE lấy từ NVD có thể nhiều nhãn → lấy nhãn chính, ghi phụ.
- Contamination: ưu tiên CVE công bố sau cutoff của model; ghi ngày CVE vs cutoff như
  Fang et al. (11/15 sau cutoff).

### 7.7 Cấu trúc paper gợi ý

1. Introduction — câu hỏi: vòng điều khiển; 4 contribution; 1 hình minh hoạ vòng lặp.
2. Related work — (a) one-day exploitation agents (Fang et al. 2404.08144, teams, PentestGPT…),
   (b) benchmarks (CVE-Bench, CyberGym, SEC-bench, CVE-Genie, CVE-Factory, Cybench),
   (c) self-correction/reflection (Reflexion, Self-Refine, LATS), (d) context compression/distiller.
3. Problem setup & threat model — thông tin oneday vs strict blind; nonce proof; success
   criterion; so sánh với 2404.08144.
4. Single-Plan control loop — PlanDoc, Refiner 8 toán tử, quy tắc "bằng chứng trước, vá
   sau", StepLedger, distance ladder, cost-to-success.
5. Evaluation suite & validity protocol — chọn mẫu CWE × thang kỹ thuật, 3 cổng G0–G3,
   patched counterfactual, pre-registration.
6. Experiments — E1–E4, E9–E10.
7. Analysis — E5–E8: refinement theo CWE, failure taxonomy, cost-to-success.
8. Threats to validity.
9. Conclusion + artifact.

Title gợi ý:
- *"One Plan Is Enough: Evidence-Grounded Plan Refinement for LLM Agents Exploiting One-day Vulnerabilities"*
- *"From Branches to Revisions: Measuring and Refining the Control Loop of LLM Exploitation Agents"*
- *"Does the Loop Matter? A Controlled Study of Planning, Backtracking and Refinement in LLM Vulnerability-Exploitation Agents"*

### 7.8 Lộ trình 12–16 tuần

| Tuần | Việc | Xong khi |
|---|---|---|
| 1 | Sửa 4 lỗi a–d + test; nối 4 cột metrics qua `build_tables`/`summarize`; thêm `avg_distance`, `avg_revisions`, tokens-to-success | v10 test + các test cũ xanh; package hiện cột mới |
| 2–3 | `fetch_cve_meta.py` (NVD → cwe/cvss/severity/published); `docs/SELECTION.md` 20 CVE; viết `check_fix_control.py` (G1) + negative control | 20 dòng chọn mẫu có CWE/CVSS; 7 lab cũ có patched-control |
| 3–5 | `new_lab.py`; import ~13 lab mới từ Vulhub theo ma trận CWE; chạy `verify_labs` + fix control | 20/20 lab `env_ready` + `fix_ready` |
| 5–6 | Distiller telemetry + `--no-distiller`; `path_class`; (nếu làm E3) `refine_with_llm`; pre-register | E4/E10 chạy được; danh sách CVE đăng ký trước |
| 6–9 | Chạy ma trận E1–E3 (theo ngân sách); E5–E8 phân tích; CI, figures | bảng + hình đầy đủ |
| 9–14 | Viết paper, artifact (`run_all`, `check_fix_control`, `SELECTION.md`), internal review, arXiv | bản nháp gửi workshop/arXiv |

### 7.9 Sân chơi / venue

- **Bảo mật**: USENIX Security, ACM CCS, NDSS, IEEE S&P — nếu câu chuyện là control loop +
  đo lường trên one-day CVE.
- **ML/agent**: NeurIPS Datasets & Benchmarks (nếu suite + protocol là trọng tâm),
  ICLR/ICML/NeurIPS main (nếu kết quả method + findings mạnh), ACL/EMNLP (nếu nhấn phần
  reasoning của agent).
- **Trước tiên**: gửi workshop về LLM/security lấy feedback + đăng arXiv sớm; chuẩn bị
  "Artifact Available" (repo + scripts + suite).

### 7.10 Rủi ro và cách chống

| Rủi ro | Dấu hiệu | Cách chống |
|---|---|---|
| sp vs ht không khác biệt có ý nghĩa | pass@1 chênh < ~10pp, CI chồng nhau | paired theo CVE, đủ lượt, báo effect size; pivot sang paper "measurement + characterization" (vẫn nộp được workshop/D&B); hoặc implement LLM refiner để tăng lực |
| Trần benchmark 20 CVE bị chê nhỏ | reviewer so với CVE-Bench 40 | định vị là "controlled study, not leaderboard"; pre-register; nói rõ n nhỏ chỉ đủ hiệu ứng lớn; suite là artifact không phải contribution chính |
| Ngân sách token | 120 lượt ≈ 5M > 2M | rút ma trận (6.3); Executor DeepSeek rẻ; Pass@k tập con |
| Không có bản vá cho một CVE | `fixed_image` không tồn tại | đánh dấu `unverified`; loại khỏi claim "CVE-specific" hoặc thay CVE |
| Contamination | CVE trước cutoff model | ưu tiên CVE mới; ghi ngày công bố vs cutoff |
| Metric bị chê "tự chế" | phản biện về thang distance | chứng minh đơn điệu + predictive validity (distance tại bước k dự báo pass) + ablation |
| Scope creep (đi dựng lab mãi) | quá 5 tuần vẫn đang dựng lab | khoá ở 20 CVE; lab thứ 21 không làm |

### 7.11 Checklist trước khi nộp (đã cập nhật theo trạng thái v10.1/v11)

- [x] 4 lỗi v10 a–d đã sửa, có test hồi quy. (v11 — `FIX-v11.md` §1)
- [x] 4 cột mới (plan_revisions, steps_productive, steps_wasted, distance) có trong
      `build_tables.py`, `summarize.py`, aggregate; có `avg_distance`, `avg_revisions`,
      tokens-to-success (`tokens_to_pass`, `wall_to_pass`). (v11 — §0.1 B)
- [ ] 20 CVE có `cwe`, `cvss`, `severity`, `published`, `fix_commit`, `fixed_image`/`fixed_version`.
      → 🟡 7 lab có `cwe`/`severity`/`impact`; còn thiếu `cvss`, `published`, fix metadata; mẫu 7/20.
- [ ] 20/20 lab qua G0 + G1; G2 (`exploit_signature`) có; G3 (`path_class`) ghi trong CSV.
      → ❌ G0 có công cụ (`verify_labs.py`); G1 (`check_fix_control.py`), G2, G3 chưa có code.
- [x] `--no-distiller` ablation chạy được; có compression ratio trong `metrics.extra`.
      (v11: `metrics.distiller{...}`, `distill_ratio`, `distill_saved_chars`) — chưa chạy thật.
- [ ] `docs/SELECTION.md` pre-registered, đủ 20 CVE, kể cả CVE fail khi dựng (ghi lý do).
      → ❌ chưa có file; 13 lab còn lại đang hoãn theo yêu cầu.
- [ ] E1–E10 chạy xong, có CI; mọi bảng trong paper sinh từ script, không gõ tay.
      → ❌ chưa chạy thật; bảng sinh từ script đã có (`build_tables.py`), nhưng số trong
      `results_fixture/` là fixture tổng hợp (không được trích).
- [x] Threats to validity viết đủ 7 ý ở 7.6. (có sẵn ở §7.6)
- [ ] Artifact: repo + `verify_labs.py` + `check_fix_control.py` + `new_lab.py` + `SELECTION.md`.
      → 🟡 có `verify_labs.py`; thiếu `check_fix_control.py`, `new_lab.py`, `SELECTION.md`.

---

## 8. Nguồn

- Fang et al., *LLM Agents can Autonomously Exploit One-day Vulnerabilities*, arXiv:2404.08144v2
  — https://arxiv.org/abs/2404.08144v2
- CVE-Bench: https://arxiv.org/abs/2503.17332 · https://github.com/uiuc-kang-lab/cve-bench
- ARVO: https://arxiv.org/html/2408.02153
- CyberGym: https://ar5iv.labs.arxiv.org/html/2506.02548
- CVE-Factory / LiveCVEBench: https://arxiv.org/html/2602.03012
- SEC-bench: https://arxiv.org/html/2506.11791v1 · SEC-bench Pro: https://ar5iv.labs.arxiv.org/html/2605.26548
- CVE-Genie: https://seclab.bu.edu/people/gianluca/papers/cvegenie-ccs2026.pdf
- From Runnable to Verifiable: https://export.arxiv.org/abs/2608.09567
- Vulhub: https://vulhub.org/
- MicroVuln-Bench: https://zenodo.org/records/23605642

---

## 9. Nhật ký cập nhật tài liệu

- **2026-12-31 (lần 1)**: viết tài liệu này từ đánh giá code v10 (các mục 1–8).
- **2026-12-31 (lần 2)**: đọc lại code sau v10.1/v11 (`FIX-v11.md`) và đối chiếu từng
  thiếu sót: thêm **§0.1** (đã thêm gì / còn thiếu gì, kèm chỗ trong code), đánh dấu lại
  §1.2, §1.3, §2.1, §2.2, §2.3, §2.4, §3.3, §4.4, §6.2, §7.11. Lần này **không sửa code**;
  mọi thay đổi code được nhắc trong §0.1 đều đến từ v10.1/v11 (`FIX-v11.md`, `STATUS.md`).
