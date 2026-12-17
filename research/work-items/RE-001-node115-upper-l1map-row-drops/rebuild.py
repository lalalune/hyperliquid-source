#!/usr/bin/env python3
"""Rebuild L1Map destructors for 152-, 168- and 304-byte rows and compare them with upper-half node 115 FDEs.

Static only: the probe is compiled, never run, and the node is read as bytes. The probe source is src/bin; the
L1Map type and the layout macros are those of RE-001-node115-alt-l1map-insert and RE-001-node115-alt-l1map-ops, and
the object scan and the comparison are the unchanged code of the alt-l1map-ops and alt-l1map-rows packets.
  --build DIR   compile the probe with cargo into DIR and take the functions from there
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: search every free upper-half FDE for equal functions
Without --build the stored bodies are compared with the node again and records.json must not change.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-001-node115-alt-l1map-ops/rebuild.py"
spec = importlib.util.spec_from_file_location("l1map_ops_rebuild", SOURCE)
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
rows = ops.rows


def text_midpoint():
    from elftools.elf.elffile import ELFFile
    with open(rows.ROOT / "artifacts/node/115/hl-node", "rb") as handle:
        text = ELFFile(handle).get_section_by_name(".text")
        return text["sh_addr"] + text["sh_size"] // 2


_discover = rows.discover


def discover(target, built):
    """The search of the rows packet, kept to upper-half FDEs (the lane of issue 3929)."""
    found, rejected = _discover(target, built)
    mid = text_midpoint()
    lower = sorted(s for s in found if s < mid)
    print("lower-half matches not recorded:", len(lower), " ".join(hex(s) for s in lower))
    return {s: n for s, n in found.items() if s >= mid}, [r for r in rejected if int(r[0], 16) >= mid]


ops.HERE = HERE
rows.HERE = HERE
rows.discover = discover

if __name__ == "__main__":
    rows.main()
