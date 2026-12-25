#!/usr/bin/env python3
"""Rebuild three Vec collections (a rayon LinkedList<Vec<T>> drop and two Vec::from_iter over Map adapters) with sixteen codegen units and compare them with node #115.

Static only: the probes are compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The code is the rebuild module of RE-002-node115-alloc-p04-rayon-extend pointed at this directory. Only the
source files, the codegen-unit count in Cargo.toml and the function families differ.
"""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("rayon_extend_rebuild", HERE.parent/"RE-002-node115-alloc-p04-rayon-extend/rebuild.py")
extend = importlib.util.module_from_spec(spec)
spec.loader.exec_module(extend)
ops = extend.ops
ops.HERE = ops.rows.HERE = HERE
plain_kind = extend.kind


def kind(symbol):
    for name in ("from_iter", "fold", "complete"):
        if re.search(rf"(?<!\d){len(name)}{name}", symbol):
            return name
    try:
        return plain_kind(symbol)
    except ValueError:
        return "other"


ops.rows.kind = extend.kind = kind

if __name__ == "__main__":
    ops.rows.main()
