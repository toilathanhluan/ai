# results_fixture — bộ run TỔNG HỢP (synthetic), không phải số đo

96 run = 8 lab × 2 agent (ht/react) × 2 mode (blind/oneday) × 3 lượt, **tất cả success**.

Dùng để: test đường ống (summarize → bảng → hình → provenance), test format paper,
kiểm tra `build_tables.py` chạy đúng sau khi bạn sửa code.

KHÔNG dùng để: viết "Pass@1 = 1.000" vào bảng kết quả như số đo thật.

Mỗi file run mang `data_source = "synthetic_fixture"`, `fixture_profile = "all_success"`,
và `SOURCE.tsv` liệt kê 96/96 dòng là fixture. Khi run THẬT chảy vào `results/runs/`,
`build_tables.py` tự ghi nguồn là `real_runs` — hai bộ không lẫn vào nhau.

Bỏ bộ này: xoá thư mục `results_fixture/`. Không ảnh hưởng `results/`.
