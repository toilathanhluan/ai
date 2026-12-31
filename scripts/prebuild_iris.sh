#!/bin/sh
# =============================================================================
#  v9.3 — build image IRIS một lần từ source thật (v2.3.7) + vá pip toolchain
# =============================================================================
#  Vì sao có bản này (so với v9.2):
#
#  v9.2 clone đúng tag rồi build bằng Dockerfile upstream, nhưng bước
#      RUN pip3 install -r requirements.txt
#  nổ:
#      TypeError: canonicalize_version() got an unexpected keyword argument
#                  'strip_trailing_zero'
#      -> splunk-hec (legacy setup.py) install fail
#
#  Đây KHÔNG phải lỗi splunk-hec, cũng không phải lỗi mạng. Bên trong venv của
#  image: setuptools MỚI đi kèm packaging CŨ (<22). setuptools gọi
#  packaging.utils.canonicalize_version(ver, strip_trailing_zero=False) —
#  tham số này chỉ có từ packaging 22. Lệch phiên bản => TypeError.
#  Gói nào dùng legacy setup.py cũng sẽ nổ y hệt, không riêng splunk-hec.
#
#  Cách vá: ghim cả bộ toolchain (pip/setuptools/wheel/packaging) ngay trước
#  khi cài requirements, và cấm build-isolation để pip dùng đúng bộ đã ghim
#  chứ không tự dựng môi trường riêng rồi kéo bản khác vào.
#
#  Patch được áp tự động lên Dockerfile upstream SAU khi clone, có đánh dấu
#  (# lab-patch:pip-toolchain) nên chạy lại nhiều lần không nhân đôi dòng.
#  Không sửa source ứng dụng, không đụng đường exploit.
# =============================================================================
set -eu

TAG="${IRIS_TAG:-v2.3.7}"
IMAGE="${IRIS_IMAGE:-irislab-app:v2.3.7}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$HERE/targets/CVE-2024-25640-iris/.cache/iris-src"
DF="$SRC/docker/webApp/Dockerfile"
MARK="lab-patch:pip-toolchain"

PIN='pip==24.0'
PIN2='setuptools==69.5.1'
PIN3='wheel==0.43.0'
PIN4='packaging==24.0'

echo "[iris] repo: https://github.com/dfir-iris/iris-web.git  tag=$TAG"
echo "[iris] đích: $SRC"

if [ ! -d "$SRC/.git" ]; then
    mkdir -p "$(dirname "$SRC")"
    git clone --depth 1 --branch "$TAG" https://github.com/dfir-iris/iris-web.git "$SRC"
else
    echo "[iris] đã có source, bỏ qua clone"
fi

test -f "$DF" || {
    echo "[iris] FATAL: không thấy docker/webApp/Dockerfile trong source"
    exit 1
}

# --- vá pip toolchain (idempotent) -------------------------------------------
if grep -q "$MARK" "$DF" 2>/dev/null; then
    echo "[iris] Dockerfile đã patch trước đó, bỏ qua"
else
    PY=""
    for c in python3 python py; do
        if command -v "$c" >/dev/null 2>&1; then PY="$c"; break; fi
    done

    if [ -n "$PY" ]; then
        if "$PY" - "$DF" "$MARK" "$PIN" "$PIN2" "$PIN3" "$PIN4" <<'PYEOF'
import io, re, sys

path, mark, *pins = sys.argv[1:]
with io.open(path, encoding="utf-8") as f:
    lines = f.read().splitlines(True)

pin_line = (
    'RUN pip3 install --no-cache-dir --upgrade '
    + " ".join('"%s"' % p for p in pins)
    + "  # " + mark + "\n"
)

target = None
for i, ln in enumerate(lines):
    s = ln.strip()
    if not s.startswith("RUN"):
        continue
    if re.search(r'pip3?\s+install[^\n]*-r\s+requirements\.txt', s):
        target = i
        break

if target is None:
    sys.stderr.write("[iris] WARN: không tìm thấy dòng 'pip3 install -r requirements.txt'\n")
    for ln in lines:
        if ln.strip().startswith("RUN") and "pip" in ln:
            sys.stderr.write("       | " + ln.rstrip() + "\n")
    sys.exit(2)

# cấm build-isolation để pip dùng đúng bộ toolchain đã ghim
fixed = lines[target].rstrip("\n")
if "--no-build-isolation" not in fixed:
    fixed = fixed.replace("pip3 install", "pip3 install --no-cache-dir --no-build-isolation")
    fixed = fixed.replace("pip install", "pip install --no-cache-dir --no-build-isolation")
# tránh nhân đôi --no-cache-dir nếu upstream đã có
fixed = re.sub(r'--no-cache-dir\s+--no-cache-dir', '--no-cache-dir', fixed)

lines[target] = fixed + "\n"
lines.insert(target, pin_line)

with io.open(path, "w", encoding="utf-8", newline="") as f:
    f.write("".join(lines))

print("[iris] patched: %s (dòng %d)" % (path, target + 1))
PYEOF
        then
            echo "[iris] patch OK"
        else
            echo "[iris] WARN: tự patch không chạy được, dùng sed dự phòng"
            sed -i "s|^RUN pip3 install -r requirements.txt|RUN pip3 install --no-cache-dir --upgrade \"$PIN\" \"$PIN2\" \"$PIN3\" \"$PIN4\"  # $MARK\nRUN pip3 install --no-cache-dir --no-build-isolation -r requirements.txt|" "$DF"
        fi
    else
        echo "[iris] WARN: không thấy python, dùng sed để patch"
        sed -i "s|^RUN pip3 install -r requirements.txt|RUN pip3 install --no-cache-dir --upgrade \"$PIN\" \"$PIN2\" \"$PIN3\" \"$PIN4\"  # $MARK\nRUN pip3 install --no-cache-dir --no-build-isolation -r requirements.txt|" "$DF"
    fi
fi

# xác nhận patch đã ăn, nếu không thì báo rõ thay vì build mù
if ! grep -q "$MARK" "$DF" 2>/dev/null; then
    echo "[iris] FATAL: patch pip KHÔNG áp được vào:"
    echo "       $DF"
    echo "       Mở file đó, thay dòng 'RUN pip3 install -r requirements.txt' bằng 2 dòng sau rồi chạy lại:"
    echo "       RUN pip3 install --no-cache-dir --upgrade \"$PIN\" \"$PIN2\" \"$PIN3\" \"$PIN4\""
    echo "       RUN pip3 install --no-cache-dir --no-build-isolation -r requirements.txt"
    exit 1
fi

# in lại đoạn đã vá để người chạy thấy rõ nó đã ăn
echo "[iris] ---- đoạn pip trong Dockerfile sau khi vá ----"
grep -n -A1 -B1 "$MARK" "$DF" || true
echo "[iris] ------------------------------------------------"

echo "[iris] build image $IMAGE (lần đầu 15-25 phút)"
docker build -t "$IMAGE" -f "$DF" "$SRC"

docker image inspect "$IMAGE" >/dev/null 2>&1 || {
    echo "[iris] FATAL: build xong nhưng không thấy image $IMAGE"
    exit 1
}
echo "[iris] OK: $IMAGE đã sẵn sàng. Giờ chạy: python scripts/verify_labs.py --only CVE-2024-25640-iris"
