#!/usr/bin/env python3
"""Rebuild L1Map::remove for nested-map values with codegen-units = 3 and compare it with node #115.

Static only: the probes are compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

Build, object scan, names and comparison are those of RE-001-node115-alt-l1map-ops (which uses
RE-001-node115-alt-l1map-rows); only the probe directory differs.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('l1map_ops_rebuild', HERE.parent/'RE-001-node115-alt-l1map-ops/rebuild.py')
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
ops.HERE = ops.rows.HERE = HERE
insert, run, compare = ops.insert, ops.run, ops.compare

if __name__ == '__main__':
    ops.rows.main()
