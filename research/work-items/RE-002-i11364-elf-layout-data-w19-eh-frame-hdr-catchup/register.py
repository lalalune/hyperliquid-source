#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w19: .eh_frame_hdr search-table catch-up for all registered FDEs.

MIT. Reuses the exact method and corruption controls of
RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/register.py, scanning every registered raw-equal
.eh_frame data window across research/data-windows.json whose FDEs do not yet have a registered
.eh_frame_hdr search-table entry (e.g. elf-data-core-dec24-w2 and any shard added later,
dex-registry-unwind-eh-frame, snapshot-unwind, fp-risk-*).

An entry is (initial_location - H, fde_address - H) with initial_location decoded strictly from
each registered .eh_frame window's committed source bytes and verified against registered .text
windows. The 8 computed bytes must equal the node's .eh_frame_hdr slot.

  register.py              import: entries.tsv, hdr.bin, summary.json, shard and pins
  register.py --check      verify every committed entry against the node again
  register.py --self-test  the w2 corruption controls on these entries
"""
import bisect
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "w2_register",
    ROOT / "research/work-items/RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/register.py",
)
W2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W2)

W2.HERE = HERE
W2.PACKET = "research/work-items/" + HERE.name
W2.SHARD = "research/data-windows/elf-layout-data-w19-eh-frame-hdr.json"


def _already_covered_hdr_fdes():
    """Return set of FDE VAs whose .eh_frame_hdr slot is already covered by another shard (O(N))."""
    node = W2.Node()
    taken = W2.data_windows(W2.SECTION)
    starts = [s for s, _, _ in taken]
    covered = set()
    for fde_va, slot in node.slot_of.items():
        va = node.hdr + W2.TABLE_AT + 8 * slot
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and taken[i][0] <= va < taken[i][1]:
            covered.add(fde_va)
    return covered


def read_inputs():
    """Parse complete FDE records from every registered raw-equal .eh_frame window not yet in .eh_frame_hdr."""
    covered = _already_covered_hdr_fdes()
    index = json.loads(W2.read("research/data-windows.json"))
    shards = [s if isinstance(s, str) else s["path"] for s in index.get("shards", [])]
    rows = []
    for shard in sorted(shards):
        doc = json.loads(W2.read(shard))
        for w in doc.get("data_windows", []):
            if w.get("target") != "node115" or w.get("section") != ".eh_frame":
                continue
            src = w.get("source")
            if not src or src.get("encoding") != "binary":
                continue
            blob = W2.read(src["path"])[src["offset"]:src["offset"] + src["length"]]
            if len(blob) != w["size"]:
                continue
            pos = 0
            base = w["address"]
            while pos + 8 <= len(blob):
                length, cie_ptr = struct.unpack_from("<Ii", blob, pos)
                if length == 0 or length == 0xffffffff:
                    break
                rec_size = length + 4
                if pos + rec_size > len(blob):
                    break
                if cie_ptr != 0:
                    fde_va = base + pos
                    if fde_va not in covered:
                        rows.append((shard, fde_va, rec_size))
                pos += rec_size
    rows.sort(key=lambda r: (r[1], r[0]))
    return rows


W2.read_inputs = read_inputs
_build = W2.build


def build(*args):
    files, shard = _build(*args)
    return files, shard.replace(
        "\"id\":\"node115-elf-layout-w2-hdr-",
        "\"id\":\"node115-elf-layout-w19-hdr-",
    )


W2.build = build

if __name__ == "__main__":
    W2.main()
