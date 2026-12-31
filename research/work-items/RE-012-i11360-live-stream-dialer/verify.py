#!/usr/bin/env python3
"""RE-012 #11360: node #115 reads and writes the bytes of a followed live stream.

    python3 -B verify.py               # check wire.tsv against #115 code, and the relay row
    python3 -B verify.py --self-test   # also require byte patches of #115 to break rows
    python3 -B verify.py --write       # rewrite read.tsv, row.tsv and controls.json

wire.tsv was captured by src/hl-node/tests/live_stream_processes.rs from the sockets of an hl-node
process built from this repository. Nothing here opens a socket or executes the node.
"""
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-i11360-client-records-between-processes" / "verify.py"
DIGEST = "ff160d3f09ac47c270b8fa5f68d4a0d9f8dbede87d2a8a6426c4316858c5e19a"
if hashlib.sha256(BASE.read_bytes()).hexdigest() != DIGEST:
    raise SystemExit("harness changed: " + str(BASE))
spec = importlib.util.spec_from_file_location("client_records", BASE)
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
X = R.X

# The rows that the two copies of the listener add to the relay table: address, bytes, meaning. The
# value is passed in rcx, and its +0x40 is the limit that 0x57e6750 applies to the known transactions
# (RE-012-node115-gossip-connection-updates).
ROWS = [
    [(0x2AD2285, "0fb64c2427", "the group of the greeting"),
     (0x2AD228D, "888c2444030000", "row +0xa4 = group"),
     (0x2AD2294, "89842440030000", "row +0xa0 = address"),
     (0x2AD22E1, "48c78424e0020000e8030000", "row +0x40 = 1000 known transactions"),
     (0x2AD22FD, "488d8c24a0020000", "rcx = the row, rsp+0x2a0")],
    [(0x2ACE264, "0fb64c2408", "the group of the greeting"),
     (0x2ACE26C, "888c2474030000", "row +0xa4 = group"),
     (0x2ACE273, "89842470030000", "row +0xa0 = address"),
     (0x2ACE2C0, "48c7842410030000e8030000", "row +0x40 = 1000 known transactions"),
     (0x2ACE2DC, "488d8c24d0020000", "rcx = the row, rsp+0x2d0")],
]
CALLS = [
    [(0x2AD2308, 0x2DC17F0, "insert the row"), (0x2AD2CB4, 0x2B7A140, "send the greeting reply")],
    [(0x2ACE2E7, 0x2DC17F0, "insert the row")],
]


def row(image):
    out = ["address\tbytes\tmeaning"]
    for site, calls in zip(ROWS, CALLS):
        owner = image.fde(site[0][0])
        for va, code, text in site:
            code = bytes.fromhex(code)
            at = image.offset(va)
            if image.blob[at:at + len(code)] != code or image.fde(va) != owner:
                raise X.EvidenceError("row at %#x" % va)
            out.append("%#x\t%s\t%s" % (va, code.hex(), text))
        for va, target, text in calls:
            at = image.offset(va)
            found = va + 5 + struct.unpack_from("<i", image.blob, at + 1)[0]
            if image.blob[at] != 0xE8 or found != target or image.fde(va) != owner:
                raise X.EvidenceError("call at %#x" % va)
            out.append("%#x\t%s\t%s (%#x)" % (va, image.blob[at:at + 5].hex(), text, target))
    return out


def main():
    image = X.load_image()
    rows = [line.split("\t") for line in (HERE / "wire.tsv").read_text().splitlines()]
    read = R.check(image, rows)
    bad = [line for line in read if not line.endswith("=")]
    if bad or not rows:
        raise SystemExit("differs from #115:\n" + "\n".join(bad))
    files = {"read.tsv": ["row\tsender\tmessage\tlz4\tbody_bytes\tbody_sha256_16\tread_and_written"] + read,
             "row.tsv": row(image)}
    write = "--write" in sys.argv
    if write or "--self-test" in sys.argv:
        R.CONTROLS = [control for control in R.CONTROLS if control[4] == "stream"]
        files["controls.json"] = [json.dumps(R.controls(image, rows), indent=1, sort_keys=True)]
    for name, lines in files.items():
        text = "\n".join(lines) + "\n"
        if write:
            (HERE / name).write_text(text)
        elif (HERE / name).read_text() != text:
            raise SystemExit("drift in " + name)
    print(X.SHA256)
    print("rows=%d identical=%d row_instructions=%d%s" % (len(read), len(read), len(files["row.tsv"]) - 1,
          " controls=%d" % len(R.CONTROLS) if "controls.json" in files else ""))


if __name__ == "__main__":
    main()
