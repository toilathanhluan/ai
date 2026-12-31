# Bảng 4 — Single-plan: đi được bao xa, vá bao nhiêu lần, tốn bao nhiêu để PASS

`distance TB` = giá trị trung bình của thang 0..1 (0.45 = chỉ thấy bề mặt, 0.75 = đã có primitive, 1.00 = khai thác được verify). `tokens/pass` và `giây/pass` chỉ tính trên **run thành công** — trung bình trên mọi run sẽ bị các lab chết sớm kéo xuống và không trả lời được câu "tốn bao nhiêu để pass".

| Agent | Mode | runs | distance TB | revision TB | bước có ích | tokens/pass | giây/pass |
|---|---|---|---|---|---|---|---|
| sp | blind | 21 | 0.81 | 2.4 | 44% | 79,490 | 738 |
| sp | oneday | 21 | 0.88 | 2.0 | 44% | 69,987 | 616 |
