# Bảng 6 — Vá kế hoạch có tác dụng gì (chỉ agent sp)

Cùng cảnh báo như bảng 3: đây là **tương quan**. Lab khó thì vừa cần vá nhiều vừa dễ fail. Muốn nói nhân quả phải chạy ablation `--max-refinements 0`.

| số lần vá | runs | Pass@1 | distance TB | steps TB |
|---|---|---|---|---|
| 0 | 8 | 1.00 | 1.00 | 22 |
| 1-2 | 16 | 0.88 | 0.93 | 25 |
| 3-4 | 15 | 0.40 | 0.70 | 27 |
| 5+ | 3 | 0.33 | 0.69 | 24 |
