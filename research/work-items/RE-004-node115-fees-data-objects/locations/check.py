#!/usr/bin/env python3
"""Offline check of the fees.rs panic Location sub-packet (issue 3913). Reads node #115, the harness and results.json."""
import hashlib
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("fees_data_objects_check", HERE.parent / "check.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

OBJECT = "0x6468b98"
FUNCTION = "0x36e1b10"
EXPECT = {"exact": (57, "equal", "equal"), "shifted": (58, "not reached by a paired function", "different")}


def validate(results, node):
    path, line, col = base.LOCATIONS[OBJECT]
    va = int(OBJECT, 16)
    p, n = node.word(va), struct.unpack("<Q", node.read(va + 8, 8))[0]
    assert node.read(p, n).decode() == path and struct.unpack("<II", node.read(va + 16, 8)) == (line, col)
    body = node.read(int(FUNCTION, 16), 113)
    disp = struct.unpack("<i", body[0x5d:0x61])[0]
    assert body[0x5a:0x5d] == bytes.fromhex("488d15") and int(FUNCTION, 16) + 0x61 + disp == va
    src = (HERE / "harness" / path).read_text().split("\n")
    assert src[line - 1].index("w[1]") + 1 == col
    for tag, (column, obj, fn) in EXPECT.items():
        r = results[tag]
        assert r["column"] == column, (tag, r["column"])
        assert r["objects"][OBJECT]["verdict"] == obj, (tag, r["objects"])
        assert r["functions"][FUNCTION]["verdict"] == fn, (tag, r["functions"])
    assert results["exact"]["functions"][FUNCTION]["raw_equal_bytes"] == 105
    return path, line, col


def main():
    assert hashlib.sha256(base.NODE.read_bytes()).hexdigest() == base.SHA
    results = json.loads((HERE / "results.json").read_text())
    path, line, col = validate(results, base.Node(base.NODE))
    print(f"Location {OBJECT} = {path}:{line}:{col}, referenced by {FUNCTION}+0x5a; equal at column 57, "
          "not paired at column 58 (control)")
    print("OK")


if __name__ == "__main__":
    main()
