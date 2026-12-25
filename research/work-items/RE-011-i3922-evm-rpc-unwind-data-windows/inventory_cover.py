"""MIT. How many evm-rpc inventory functions have their FDE inside an .eh_frame data window,
counting the windows of other shards only, and counting this packet too."""
import bisect
import csv
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.dont_write_bytecode = True
import unwind_compare_115 as unwind

OWN = "research/data-windows/evm-rpc-unwind-eh-frame.json"
INVENTORY = ROOT / "research/work-items/RE-011-i3922-evm-rpc-function-inventory/inventory.tsv"


def windows(with_own):
    out = []
    for path in sorted((ROOT / "research/data-windows").glob("*.json")):
        if str(path.relative_to(ROOT)) == OWN and not with_own:
            continue
        for w in json.loads(path.read_text()).get("data_windows", []):
            if w.get("target") == "node115" and w.get("section") == ".eh_frame":
                out.append((w["address"], w["address"] + w["size"]))
    return sorted(out)


def main():
    target = unwind.load_target()
    rows = list(csv.DictReader(INVENTORY.open(), delimiter="\t"))
    fdes = [target.fdes[int(r["start_va"], 16)]["fde"] for r in rows if int(r["start_va"], 16) in target.fdes]
    print("inventory rows", len(rows), "with an FDE", len(fdes))
    for label, flag in (("other shards only", False), ("with this packet", True)):
        cov = windows(flag)
        lo = [c[0] for c in cov]
        n = 0
        for va in fdes:
            i = bisect.bisect_right(lo, va) - 1
            n += i >= 0 and cov[i][1] > va
        print("FDE inside an .eh_frame data window,", label + ":", n)


if __name__ == "__main__":
    main()
