"""Match historical add_deposit observations and verify today's registered placement."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

START, END = 0x44AD9E0, 0x44AE31F
OVERLAP = "registry windows overlapping 0x44ad9e0..0x44ae31f: "
EVIDENCE = "research/work-items/RE-001-node115-vaults-add-deposit/records.json"


def check_deposit_replay(case, output, log):
    # The three narrowing runs predate registration. All other observations
    # still come from the same pinned image and must match their saved logs.
    log_lines = log.splitlines()
    case.assertIn(OVERLAP + "[]", log_lines)
    live = []
    for line in output.splitlines():
        if line.startswith(OVERLAP):
            live.append(line)
        else:
            case.assertIn(line, log_lines)

    registry = load_registry(ROOT)
    hits = [w for w in registry["windows"] if w["target"] == "node115"
            and w["start"] < END and w["end"] > START]
    case.assertEqual(len(hits), 1)
    row = hits[0]
    case.assertEqual(live, [OVERLAP + repr([row["id"]])])
    case.assertEqual((row["start"], row["end"], row["component"]), (START, END, "vaults"))
    history = ReplacedRows(ROOT, registry)
    original = history.pinned(row, lambda w: w["evidence"] == EVIDENCE)
    case.assertEqual(history.compare(original)["raw_equal_bytes"], 2249)
