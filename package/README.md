# Bộ kết quả benchmark — SỐ LIỆU TỔNG HỢP (fixture) — KHÔNG trích vào paper

- Run: **126** · ô (CVE×agent×mode): **42** · Pass@3
- Harness: 3.4.2
- Agent: ht-backtrack, react-baseline, sp-single-plan · Mode: blind, oneday
- Lab: 7

## Trong này có gì

```
data/summary_metrics.csv      một dòng = một run (đúng cột runner.py ghi)
data/summary_aggregate.csv    một dòng = một ô (CVE×agent×mode)
data/per_condition.csv        một dòng = một điều kiện (agent×mode)
data/backtrack_effect.csv     backtrack vs thành công, theo lab
data/refinement_effect.csv    số lần vá kế hoạch vs thành công (agent sp)
data/by_cwe.csv               mẫu theo lớp lỗ hổng (CWE)
tables/table1_per_lab.md      bảng Pass@k từng lab
tables/table2_by_condition.md tổng hợp theo điều kiện
tables/table3_backtrack.md    tương quan backtrack (đọc kỹ cảnh báo nhân quả)
tables/table4_single_plan.md  distance / revision / bước có ích / token-để-pass
tables/table5_by_cwe.md       mẫu theo CWE + severity + impact
tables/table6_refinements.md  tương quan vá kế hoạch (agent sp)
tables/tables.tex             cùng nội dung, dạng LaTeX (booktabs)
figures/fig1_pass_by_lab.svg
figures/fig2_backtrack_bins.svg
PROVENANCE.json               hash sha256 từng file + từng run (truy vết)
CHECKLIST.md                  những gì phải kiểm trước khi trích số
```

## Truy vết

`PROVENANCE.json` → `runs_sha256[run_id]` là sha256 của `trajectory.json` và
`verify.json` gốc. Nếu ai đó sửa một con số trong CSV, hash gốc vẫn đứng yên và
phép đối chiếu sẽ lộ ra. Đây là thứ reviewer có thể yêu cầu.

## Sinh lại

```bash
# từ log thật
python make_results_package.py check --results results
python make_results_package.py build --results results --out package --pass-k 3

# fixture để test đường ống
python make_results_package.py fixture --out fixture --targets targets --seed 20261228
```

## Đọc số cho đúng

- `pass1` là tỉ lệ pass trên số run của ô — với 3 run thì mỗi run = 0.33, đừng
  đọc tới hai số lẻ.
- `pass_at_k` là ước lượng không chệch (Chen et al. 2021), khác `pass1` khi n>k.
- `avg_milestone` thang 0–3 nên đọc như tiến độ khai thác, không như điểm liên tục.
- Bảng 3 và bảng 6 là tương quan. Muốn nói backtrack / vá kế hoạch *gây ra* tăng
  pass thì cần ablation (`--max-backtracks 0` / `--max-refinements 0`) trên cùng lab, mode.
- `distance` là thang 0..1 **do harness đo** (milestone + fact + nonce verify), không
  phải model tự chấm: 0.45 = mới thấy bề mặt, 0.75 = đã có primitive, 1.00 = đã verify.
- `tokens/pass` chỉ tính trên run thành công; trung bình trên mọi run sẽ bị các lab chết
  sớm kéo xuống và không trả lời được "tốn bao nhiêu để pass".
