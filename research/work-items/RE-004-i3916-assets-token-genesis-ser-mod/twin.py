#!/usr/bin/env python3
"""Negative control: compare the committed TokenGenesis body with its twin at 0x3bfdb40.

The twin has the same length and callees and is matched by the inline build in
RE-004-i3908-assets-token-genesis-ser, not by this one: this prints every
offset outside relocation fields where the committed body and the target differ.
Run from the repository root; needs artifacts/node/115/hl-node.
"""
import importlib.util
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)
TWIN = 0x3bfdb40


def main():
    doc = json.loads((PACKET / "records.json").read_text())
    record = next(r for r in doc["records"] if r["start_hex"] == "0x2759150")
    body = (PACKET / "bodies.bin").read_bytes()[record["source_offset"]:record["source_offset"] + record["built_bytes"]]
    target = verify.Target().read(TWIN, len(body))
    masked = set()
    for row in record["relocations"]:
        masked.update(range(row["offset"], row["offset"] + row["width"]))
    diff = [i for i in range(len(body)) if i not in masked and body[i] != target[i]]
    print(f"twin {TWIN:#x}: {len(body)} bytes compared, {len(masked)} relocation bytes masked, {len(diff)} differing bytes")
    for i in diff:
        print(f"  +{i:#x}: built {body[i]:02x} target {target[i]:02x}")
    return diff


if __name__ == "__main__":
    main()
