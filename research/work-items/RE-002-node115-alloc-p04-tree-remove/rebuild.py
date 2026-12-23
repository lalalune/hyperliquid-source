#!/usr/bin/env python3
"""Rebuild one L1Map row layout of RE-001-node115-alt-l1map-ops with six codegen units and compare it with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The code is the rebuild module of RE-001-node115-alt-l1map-ops pointed at this directory: the same scan, names,
comparison and relocation checks. Only the source files, the codegen-unit count in Cargo.toml and one family name (pop_first) differ.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('l1map_ops_rebuild', HERE.parent/'RE-001-node115-alt-l1map-ops/rebuild.py')
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
ops.HERE = ops.rows.HERE = HERE
kind_ops = ops.kind


def kind(symbol):
    """As in the ops packet; the probe wrapper tree_pop_first holds an inlined BTreeMap::pop_first."""
    return 'pop_first' if '14tree_pop_first' in symbol else kind_ops(symbol)


ops.kind = ops.rows.kind = kind

if __name__ == '__main__':
    ops.rows.main()
