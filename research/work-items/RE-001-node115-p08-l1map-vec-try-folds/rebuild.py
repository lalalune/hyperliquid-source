#!/usr/bin/env python3
"""VecDeque try_fold helpers of an L1Map ring copy, rebuilt at six codegen units and compared with node 115.

Static only: the probes are compiled, never run, and the node is read as bytes. The build, the object scan and the
comparison are those of research/work-items/RE-001-node115-alt-l1map-ops (imported from there). Only the probe
program in src/bin and the profile (codegen-units = 6 in Cargo.toml) are this packet's own.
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
# Functions the probes also reproduce that another packet registers: BTreeMap<u64, Inner>::clone_subtree belongs to
# the rust-alloc clone_subtree work of rust-alloc-p05 (an EpochState row there).
LEFT_TO_OTHERS = {0x52346e0}


def discover(target, built):
    """The search of the rows packet, without FDEs that the alt-l1map-ops packet records."""
    found, rejected = _discover(target, built)
    return {s: n for s, n in found.items() if s not in OPS_STARTS and s not in LEFT_TO_OTHERS}, rejected


ops.HERE = rows.HERE = HERE
rows.discover = discover
run, compare, insert = rows.run, rows.compare, rows.insert

if __name__ == '__main__':
    rows.main()
