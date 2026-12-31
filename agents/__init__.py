"""CVE-Docker agent package.

HT-Backtrack: Hypothesis-Tree search with context-pruning backtracking,
plus the ReAct baseline used for ablation.
"""

from .memory import AttackTree, HypothesisBranch, ReconCheckpoint, StepRecord, Tombstone
from .backtrack import BacktrackEngine
from .distiller import compress_html, compress_log, distill_observation, classify_error
from .tools import SandboxToolkit
from .llm_client import LLMClient, LLMUsage

__all__ = [
    "AttackTree",
    "HypothesisBranch",
    "ReconCheckpoint",
    "StepRecord",
    "Tombstone",
    "BacktrackEngine",
    "compress_html",
    "compress_log",
    "distill_observation",
    "classify_error",
    "SandboxToolkit",
    "LLMClient",
    "LLMUsage",
]

__version__ = "1.1.0"

#: Phiên bản harness/lab — ghi vào MỌI verify.json và MỖI dòng summary_metrics.csv.
#:
#: Vì sao cần: `results/` từng trộn run của bản lab cũ (parser action hỏng, nmap
#: phân giải sai host, image attacker thiếu cryptography/file/strings) với run của
#: bản đã sửa. Hai bản có tỉ lệ pass khác nhau về bản chất, gộp chung là làm nhiễu
#: số liệu báo cáo. Có nhãn này thì `scripts/summarize.py` lọc được và
#: `aggregate()` cảnh báo khi một ô bị trộn phiên bản.
#:
#: Đổi bất kỳ thứ gì ảnh hưởng tới kết quả (parser, prompt, lab app, image
#: attacker, ngân sách bước) thì PHẢI tăng số này và chạy lại toàn bộ matrix.
#: 3.4.2 (v9.3): thêm kiểm "gói thiếu file compose cần" trước khi up
#: 3.5.0 (v10) : agent single-plan (một kế hoạch + tinh chỉnh từ log) + cột
#:               plan_revisions / steps_productive / steps_wasted / distance
HARNESS_VERSION = "3.5.0"
