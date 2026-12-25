"""Check the current info-api binding and the compiled packet it superseded."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
from replaced_rows import ReplacedRows, require  # noqa: E402


def query_window(packet, start, end):
    """Return the original record only after replaying any newer placements."""
    registry = load_registry(ROOT)
    overlapping = [row for row in registry["windows"] if row["target"] == "node115"
                   and row["start"] < end and row["end"] > start]
    require(len(overlapping) == 1, f"{start:#x}: expected one overlapping window")
    live = overlapping[0]
    require((live["start"], live["end"], live["component"]) == (start, end, "info-api"),
            f"{start:#x}: changed extent or owner")
    evidence = (packet / "records.json").relative_to(ROOT).as_posix()
    rows = ReplacedRows(ROOT, registry)
    original = rows.pinned(live, lambda row: row["evidence"] == evidence)
    rows.compare(original)
    return original
