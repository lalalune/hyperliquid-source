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
CAP_LOCATIONS = {"0x6483fe0": ("l1/src/raw_vlm.rs", 17, 21), "0x6492e68": ("l1/src/scaled_vlm.rs", 16, 21),
                 "0x6493948": ("l1/src/qtys/impl_ntl.rs", 682, 1)}
CAP_FUNCTIONS = ["0x2a82220", "0x5495210", "0x5495680", "0x2b91990"]
NOT_REACHED = "not reached by a paired function"


def location(node, a):
    va = int(a, 16)
    p, n = node.word(va), struct.unpack("<Q", node.read(va + 8, 8))[0]
    return (node.read(p, n).decode(), *struct.unpack("<II", node.read(va + 16, 8)))


def validate_cap(results, node):
    for a, want in CAP_LOCATIONS.items():
        assert location(node, a) == want, (a, location(node, a))
    cap, orig = results["cap"], results["cap-original"]
    for a in CAP_LOCATIONS:
        assert cap["objects"][a]["verdict"] == "equal", (a, cap["objects"][a])
        assert orig["objects"][a]["verdict"] == NOT_REACHED, (a, orig["objects"][a])
    for a in CAP_FUNCTIONS:
        assert cap["functions"][a] == {"verdict": "callee", "differing_data": []}, (a, cap["functions"][a])
        assert orig["functions"][a]["verdict"] == "different", (a, orig["functions"][a])
    return len(CAP_LOCATIONS)


SLICE_LOCATIONS = {"0x64aa3c8": ("l1/src/qtys/impl_ntl.rs", 682, 1),
                   "0x6493b30": ("/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs", 762, 26)}
SLICE_FUNCTIONS = ["0x543dc50", "0x543e100"]


def validate_slice(results, node):
    for a, want in SLICE_LOCATIONS.items():
        assert location(node, a) == want, (a, location(node, a))
    sl, merged, orig = results["slice"], results["slice-merged"], results["slice-original"]
    for a in list(CAP_LOCATIONS)[:3] + ["0x64aa3c8", "0x6493b30"]:
        assert sl["objects"][a]["verdict"] == "equal", (a, sl["objects"][a])
    for a in list(CAP_LOCATIONS) + ["0x64aa3c8"]:
        assert merged["objects"][a]["verdict"] == NOT_REACHED and orig["objects"][a]["verdict"] == NOT_REACHED, a
    for a in SLICE_FUNCTIONS:
        assert sl["functions"][a] == {"verdict": "callee", "differing_data": []}, (a, sl["functions"][a])
        assert merged["functions"][a]["verdict"] == "not paired", (a, merged["functions"][a])
        assert orig["functions"][a]["verdict"] == "different", (a, orig["functions"][a])
    return len(SLICE_LOCATIONS)


def validate(results, node):
    path, line, col = base.LOCATIONS[OBJECT]
    va = int(OBJECT, 16)
    p, n = node.word(va), struct.unpack("<Q", node.read(va + 8, 8))[0]
    assert node.read(p, n).decode() == path and struct.unpack("<II", node.read(va + 16, 8)) == (line, col)
    body = node.read(int(FUNCTION, 16), 113)
    disp = struct.unpack("<i", body[0x5d:0x61])[0]
    assert body[0x5a:0x5d] == bytes.fromhex("488d15") and int(FUNCTION, 16) + 0x61 + disp == va
    src = (HERE / "harness" / path).read_text(encoding="utf-8").split("\n")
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
    results = json.loads((HERE / "results.json").read_text(encoding="utf-8"))
    node = base.Node(base.NODE)
    path, line, col = validate(results, node)
    n = validate_cap(results, node)
    m = validate_slice(results, node)
    print(f"Location {OBJECT} = {path}:{line}:{col}, referenced by {FUNCTION}+0x5a; equal at column 57, "
          "not paired at column 58 (control)")
    print(f"open-order cap: {n} more Locations equal (0x6483fe0 0x6492e68 0x6493948) with the split source; "
          "the unsplit source leaves them unpaired (control)")
    print(f"user-slice volume: {m} more Locations equal (0x64aa3c8, indexmap 0x6493b30); merged and unsplit controls "
          "do not pair")
    print("OK")


if __name__ == "__main__":
    main()
