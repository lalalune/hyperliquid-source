#!/usr/bin/env python3
"""RUSTC_WRAPPER: compile the crates of metadata.json with the `-C metadata` value they have in node #115.

cargo derives that value from the whole dependency graph, and not every version of the node's graph is at hand. rustc
puts it into the TypeIds of the crate. The values come from the TypeIds that #115 stores (see ../typeids.py)."""
import json, os, sys
from pathlib import Path

args = sys.argv[1:]
if "--crate-name" in args and args[args.index("--crate-name") + 1] != "build_script_build":
    values = json.loads((Path(__file__).resolve().parent / "metadata.json").read_text())
    value = values.get(f"{os.environ.get('CARGO_PKG_NAME')} {os.environ.get('CARGO_PKG_VERSION')}")
    if value:
        (at,) = [i for i, a in enumerate(args) if a.startswith("metadata=")]
        args[at] = "metadata=" + value
os.execvp(args[0], args)
