#!/usr/bin/env python3
"""RUSTC_WRAPPER: compile hyper, h2 and http with the `-C metadata` value that their TypeIds in node #115 require.

The values and the method are those of RE-002-i11389-typeid-rebuilt-rows (PR #20784).
"""
import os
import sys

VALUES = {"hyper 0.14.16": "599b44bcd6482ea8", "h2 0.3.26": "82ad4759a093441a", "http 0.2.12": "635df6f9d13670e4"}
args = sys.argv[1:]
value = VALUES.get("%s %s" % (os.environ.get("CARGO_PKG_NAME"), os.environ.get("CARGO_PKG_VERSION")))
if value and "--crate-name" in args and args[args.index("--crate-name") + 1] != "build_script_build":
    at, = [i for i, a in enumerate(args) if a.startswith("metadata=")]
    args[at] = "metadata=" + value
os.execvp(args[0], args)
