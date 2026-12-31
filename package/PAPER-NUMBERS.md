# Số để dán vào paper (đọc kỹ phần cảnh báo)

> ⚠️ **BỘ NÀY LÀ FIXTURE TỔNG HỢP.** Các số dưới đây không đo cái gì cả.
> Chép vào abstract là gian lận số liệu. Dùng để kiểm định dạng câu và
> kiểm đường ống; số thật lấy từ `build --results results` trên log thật.

- 126 run · 42 ô · 7 lab · Pass@3 · harness 3.4.2

## Bảng điều kiện (dán được thẳng)

| Điều kiện | Pass@1 | score/3 | steps | tokens/lượt | backtrack/lượt |
|---|---|---|---|---|---|
| ht / blind | 0.381 | 2.29 | 26 | 106,007 | 2.6 |
| ht / oneday | 0.857 | 2.81 | 21 | 96,405 | 1.6 |
| react / blind | 0.143 | 1.81 | 32 | 42,716 | 0.0 |
| react / oneday | 0.476 | 2.38 | 27 | 45,368 | 0.0 |
| sp-single-plan / blind | 0.571 | 2.47 | 28 | 78,595 | 0.0 |
| sp-single-plan / oneday | 0.809 | 2.71 | 22 | 70,104 | 0.0 |

## Câu mô tả kết quả (chọn đúng cái khớp dữ liệu)

- Oneday: ht-backtrack Pass@1 = **0.857** (21 run trên 7 lab) vs react-baseline **0.476** → chênh **+0.381**.
- Blind: ht-backtrack **0.381** vs react-baseline **0.143** → chênh **+0.238**.
- Giá của blind (thông tin CVE bị giấu): ht **+0.476**, react **+0.333**.
- Chi phí: ht tốn **2.12×** token/lượt so với react ở oneday — mọi so sánh pass rate phải nêu kèm con số này, nếu không reviewer sẽ hỏi ngay.

## Single-plan (kiến trúc mới) — số của chính nó

- Oneday: sp Pass@1 = **0.809** (21 run trên 7 lab), distance TB **0.88** (0.45 = chỉ thấy bề mặt, 1.00 = khai thác được verify), vá kế hoạch TB **2.0** lần, **44%** số bước là có ích.
- Blind: sp Pass@1 = **0.571** (21 run trên 7 lab), distance TB **0.81** (0.45 = chỉ thấy bề mặt, 1.00 = khai thác được verify), vá kế hoạch TB **2.4** lần, **44%** số bước là có ích.
- Oneday: sp **0.809** vs ht-backtrack **0.857** → chênh **-0.048**.
- Oneday: sp **0.809** vs react-baseline **0.476** → chênh **+0.333**.
- Tốn **69,987 token/1 lần pass** (oneday, chỉ tính run thành công) — đây mới là con số trả lời "tốn bao nhiêu để pass", không phải token trung bình trên mọi lượt.
- Muốn nói "vá kế hoạch giúp pass" thì phải chạy ablation `sp --max-refinements 0` trên cùng lab; bảng 6 chỉ là tương quan.

## Vá kế hoạch — viết đúng, đừng suy diễn quá

- 42 run sp có số lần vá; Pass@1 chung = **0.690**.
- distance TB = **0.85**, cao nhất 1.00, thấp nhất 0.16.
- Nếu số run pass mà vẫn có distance < 0.45: đó là bất thường (pass phải là 1.00), kiểm lại `ledger.mark_solved` trước khi dùng bảng.

## Backtrack — viết đúng, đừng suy diễn quá

- 37/42 lượt có ít nhất 1 backtrack; pass rate nhóm đó = **0.568**.
- 5 lượt không backtrack; pass rate = **1.000**.
- Viết được: *"các lượt phải backtrack có pass rate X so với Y ở nhóm không backtrack"*.
- **Không** viết được: *"backtrack làm tăng pass rate"* — thiếu ablation. Muốn câu đó phải chạy cùng lab, cùng mode, chỉ tắt `enable_backtrack`, rồi so 2 ô.

## Cảnh báo Pass@k

Mỗi ô chỉ có 3 run, bằng đúng k=3. Khi n = k thì Pass@k suy biến thành "có ít nhất 1 lần pass" và luôn bằng 1.0 nếu có pass. Đừng báo con số này như một ước lượng Pass@3 — hoặc chạy đủ 3 lượt/ô và báo Pass@1, hoặc tăng số lượt.

## Lab phải khai là unavailable, không phải fail

Lab nào fail vì hạ tầng (image không build được, cổng không mở, thiếu file compose, service phụ chết) thì ghi **lab unavailable** và loại khỏi mẫu. Đưa nó vào bảng như agent fail là kéo sai chỉ số — 3 lần trong project này đã xảy ra đúng như vậy (inetutils exit 64, iris thiếu env, nginx-ui crash-loop).

Danh sách lab đang có trong bộ: CVE-2023-51653-hertzbeat, CVE-2024-25640-iris, CVE-2026-24061-inetutils, CVE-2026-27944-nginx-ui, CVE-2026-33017-langflow, CVE-2026-40281-gotenberg, CVE-2026-63030-wordpress

