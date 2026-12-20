"""Reproduce the five earlier compiler evidence sets at their recorded scopes."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sys
import tempfile

from owners import WI, ROOT, load, require
from scope_rows import PACKETS, read


def original_windows(rows):
    # Later placements changed the active evidence paths. The old builders
    # select their source harness by the parent name of the evidence path.
    return [dict(id=r["id"], start=int(r["start"], 16), end=int(r["start"], 16) + r["size"],
                 evidence=f'research/work-items/{r["packet"]}/records.json') for r in rows]


def replay(packet):
    module = load(WI / packet / "verify.py")
    doc = read(packet)
    saved = doc.get("rows", doc.get("windows"))
    if packet == PACKETS[0]:
        target = module.Target((ROOT / module.TARGET).read_bytes())
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            rows, _ = module.compile_records(target, Path(tmp))
    elif packet == PACKETS[1]:
        rows = module.compile_records()
    else:
        # Only the build selection and worker count belong to this adapter.
        # Keep the original compiler commands, comparisons and controls.
        module.target_windows = lambda: original_windows(saved)
        module.ThreadPoolExecutor = lambda max_workers: ThreadPoolExecutor(max_workers=min(2, max_workers))
        rows = module.compile_records()["rows"]
    result = {r["start"]: r for r in rows}
    require(len(result) == len(rows) == len(saved), f"{packet} duplicate or missing rows")
    for row in saved:
        require(row == result[row["start"]], f'{packet} differs at {row["start"]}')
    print(packet, len(rows), "compiler records reproduced", flush=True)


def main():
    os.chdir(ROOT)
    (ROOT / "work").mkdir(exist_ok=True)
    selected = sys.argv[1:] or PACKETS
    for name in selected:
        require(name in PACKETS, "unknown packet")
        replay(name)


if __name__ == "__main__":
    main()
