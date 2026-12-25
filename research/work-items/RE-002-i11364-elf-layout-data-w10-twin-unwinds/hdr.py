#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w10: .eh_frame_hdr search-table entries of this packet's FDEs.

MIT. Reuses RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/register.py unchanged with this
packet's records.tsv as its sole input.

  hdr.py              import -> hdr/{entries.tsv,hdr.bin,summary.json}, shard and pins
  hdr.py --check      verify every committed entry against node #115
  hdr.py --self-test  run all 7 corruption controls
"""
import importlib.util
from pathlib import Path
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

W2.HERE = HERE / "hdr"
W2.PACKET = "research/work-items/" + HERE.name + "/hdr"
W2.SHARD = "research/data-windows/elf-layout-data-w10-eh-frame-hdr.json"
W2.INPUTS = ("research/work-items/" + HERE.name,)
_build = W2.build


def build(*args):
    files, shard = _build(*args)
    return files, shard.replace("\"id\":\"node115-elf-layout-w2-hdr-", "\"id\":\"node115-elf-layout-w10-hdr-")


W2.build = build

if __name__ == "__main__":
    W2.HERE.mkdir(exist_ok=True)
    W2.main()
