# ⚠️ DỮ LIỆU TỔNG HỢP — KHÔNG PHẢI SỐ ĐO

Toàn bộ file trong thư mục này do `make_results_package.py fixture` sinh ra bằng
bộ sinh số giả lập có seed. Mọi run đều mang:

    "data_source": "synthetic_fixture"

trong `trajectory.json` và `"synthetic": true` trong `verify.json`.

Mục đích duy nhất: kiểm tra đường ống phân tích (summary, aggregate, bảng,
hình, provenance) trước khi có log thật, để không phải chờ 6-20 giờ Docker
mới phát hiện script tổng hợp sai cột.

**Không** đưa bất kỳ con số nào ở đây vào bảng kết quả, abstract, hay hình
trong paper. Số trong đây không đo cái gì cả — chúng chỉ minh hoạ định dạng.

Muốn có bộ số liệu thật: chạy `runner.py` (sinh `results/runs/`), rồi

    python make_results_package.py check   --results results
    python make_results_package.py build   --results results --out package

Bản `build` từ log thật không mang nhãn synthetic, và mỗi dòng CSV truy được
về đúng thư mục run + hash sha256 của trajectory/verify.
