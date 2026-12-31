#!/bin/sh
# =============================================================================
#  v9.3 — đóng gói ĐÚNG cách (đây là chỗ sinh ra lỗi iris.env)
# =============================================================================
#  Lần v9.2, để tránh lọt .env chứa key thật, bước nén lọc bỏ MỌI file *.env.
#  Hệ quả: targets/CVE-2024-25640-iris/iris.env (cấu hình lab, không phải secret)
#  cũng bị lọc -> docker compose up chết ngay:
#      env file ...\targets\CVE-2024-25640-iris\iris.env not found
#
#  Luật đúng: chỉ loại .env Ở THƯ MỤC GỐC.  Sau khi nén, chạy pack_check --zip
#  để chắc không target nào trỏ tới file không có trong gói.
#
#  Dùng: bash scripts/make_package.sh [tên-gói]
# =============================================================================
set -eu

HERE="$(cd "$(dirname "$0")/.." && pwd)"
PKG="$(basename "$HERE")"
NAME="${1:-cve-benchmark-fixed-v9.3}"
PARENT="$(cd "$HERE/.." && pwd)"
OUT="$PARENT/$NAME.zip"

echo "[pack] nguồn : $HERE"
echo "[pack] đích  : $OUT"

if [ -f "$OUT" ]; then
    rm -f "$OUT"
fi

cd "$PARENT"
# Loại: .env ở gốc (key thật), cache Python, .cache (source clone của IRIS),
# thư mục build.  KHÔNG loại targets/**/*.env — đó là lỗi của v9.2.
zip -r -q "$OUT" "$PKG" \
    -x "$PKG/.env" \
    -x "*/__pycache__/*" \
    -x "*.pyc" \
    -x "*/.cache/*" \
    -x "*/.git/*" \
    -x "*/node_modules/*"

echo "[pack] xong: $(du -h "$OUT" | cut -f1)"

# chốt: gói phải tự đủ file mà compose cần
python3 "$HERE/scripts/pack_check.py" --zip "$OUT"
echo "[pack] OK — gói dùng được: $NAME.zip"
