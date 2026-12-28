#!/usr/bin/env python3
"""VecDeque fold helpers of L1Map ring copies, rebuilt at one codegen unit and compared with node 115.

Static only: the probes are compiled, never run, and the node is read as bytes. The build, the object scan and the
comparison are those of research/work-items/RE-001-node115-alt-l1map-ops (imported from there). Only the probe
programs in src/bin and the profile (codegen-units = 1 in Cargo.toml) are this packet's own.
  --build DIR   compile the probes with cargo into DIR and take the functions from there
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: search every free FDE for equal functions
Without --build the stored bodies are compared with the node again and records.json must not change.
"""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent/'RE-001-node115-alt-l1map-ops/rebuild.py'
spec = importlib.util.spec_from_file_location('l1map_ops_rebuild', SOURCE)
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
rows = ops.rows
OPS_STARTS = {r['start'] for r in json.loads((SOURCE.parent/'records.json').read_text(encoding="utf-8"))['records']}
_discover = rows.discover


def discover(target, built):
    """The search of the rows packet, without FDEs that the alt-l1map-ops packet records."""
    found, rejected = _discover(target, built)
    return {s: n for s, n in found.items() if s not in OPS_STARTS}, rejected


ops.HERE = rows.HERE = HERE
rows.discover = discover
run, compare, insert = rows.run, rows.compare, rows.insert

if __name__ == '__main__':
    rows.main()
