#!/usr/bin/env python3
"""RE-010 #3924: which side carries the end-of-object padding of the ledger padding windows.

LLVM pads the last FDE of an object to eight bytes and every other one to four (tools/unwind_compare_115.py), so four
extra DW_CFA_nop bytes in the node FDE would mean the function ends a #115 object; in the compiled FDE they mean it ends
the harness object. For every ledger.tsv row with status padding this reads the node FDE and prints which side it is.
Static parsing only.
"""
import csv
from pathlib import Path
import sys

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402


def main():
    target = uc.load_target()
    rows = [r for r in csv.DictReader(open(PACKET / "ledger.tsv"), delimiter="\t") if r["status"] == "padding"]
    node = set()
    for r in rows:
        cfa = target.frame(int(r["start"], 16))["cfa"]
        padded = uc.trimmed(cfa) != cfa
        if padded:
            node.add(int(r['start'], 16))
        print(r["start"], r["bytes"], "node-padded" if padded else "compiled-padded", r["id"])
    print("padding windows", len(rows), "bytes", sum(int(r["bytes"]) for r in rows), "node-padded", len(node),
          "compiled-padded", len(rows) - len(node))
    return int(node != {0x5439d70})


if __name__ == "__main__":
    main()
