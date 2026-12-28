#!/usr/bin/env python3
"""Upper-half node 115 FDEs that equal functions of the RE-001-node115-alt-l1map-ops probe programs.

Static only: the probes are compiled, never run, and the node is read as bytes. The probe sources, the build and
the comparison are those of research/work-items/RE-001-node115-alt-l1map-ops (unchanged, imported from there).
This packet only keeps its own records for FDEs at or above the midpoint of node 115 .text.
  --build DIR   compile the probes with cargo into DIR and take the functions from there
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
OPS_STARTS = {r["start"] for r in __import__("json").loads((SOURCE.parent / "records.json").read_text(encoding="utf-8"))["records"]}


def text_midpoint(target):
    from elftools.elf.elffile import ELFFile
    with open(rows.ROOT / "artifacts/node/115/hl-node", "rb") as handle:
        text = ELFFile(handle).get_section_by_name(".text")
        return text["sh_addr"] + text["sh_size"] // 2


_discover = rows.discover


def discover(target, built):
    """The search of the rows packet, kept to upper-half FDEs that the alt-l1map-ops packet does not record."""
    found, rejected = _discover(target, built)
    mid = text_midpoint(target)
    keep = {s: n for s, n in found.items() if s >= mid and s not in OPS_STARTS}
    return keep, [r for r in rejected if int(r[0], 16) >= mid]


rows.HERE = HERE
rows.discover = discover

if __name__ == "__main__":
    rows.main()
