"""Byte-level checks for the clock-null follow-up; never executes the target.

Run from the sparse worktree root after placing the digest-matching audit copy
at work/hl-node-115.bin and its provenance at provenance/artifacts.json:
    python3 -B research/work-items/RE-001-optiontypeinfo-systemclock-115/control-lifetime/focused_verify.py
"""

import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
with open(os.path.join(ROOT, "work/hl-node-115.bin"), "rb") as fh:
    data = fh.read()
if not (hashlib.sha256(data).hexdigest() == DIGEST):
    raise AssertionError()
with open(os.path.join(ROOT, "provenance/artifacts.json")) as fh:
    provenance = json.load(fh)
row = [f for f in provenance["files"]
       if f["path"] == "artifacts/node/115/hl-node"]
if not (len(row) == 1 and row[0]["sha256"] == DIGEST):
    raise AssertionError()

# Exact .text virtual addresses; this ELF maps them at file offset VA - 0x1000.
EXPECTED = {
    0x5FD4C91: "488b7808",              # read old control
    0x5FD4C99: "0f1100",                # clear both invoker slot words
    0x5FD4C9C: "4885ff",                # then test old control
    0x5FD4CA1: "e81a04d6ff",            # conditional old release
    0x5FD4943: "498b7d08",              # read old control
    0x5FD494B: "410f114500",            # clear both default slot words
    0x5FD4950: "4885ff",                # then test old control
    0x5FD4955: "e86607d6ff",            # conditional old release
    0x5FD499C: "4d897d00",              # publish new object
    0x5FD49A0: "4839fd",                # compare old/new controls
    0x5FD49A5: "4885ed",                # independently test new control
    0x5FD49BE: "4885ff",                # independently test old control
    0x5FD49C3: "e8f806d6ff",            # release old control
    0x5FD49C8: "49896d08",              # then publish new control
    0x5D2E792: "ff5070",                # call slot 0x70
    0x5D2E79F: "e8dc226c00",            # direct strlen; no null test
    0x5D2E7B9: "4885c0",                # genuine slot-0x90 null test
    0x5E332DE: "488b4618",              # inline manager +0x08/+0x10
    0x5E332EE: "4885c0",                # genuine internal manager test
    0x5E3330E: "488b4538",              # inline manager +0x28/+0x10
    0x5E3334A: "488b4558",              # inline manager +0x48/+0x10
    0x5E33386: "488b4578",              # inline manager +0x68/+0x10
    0x5E333C5: "488b8598000000",        # inline manager +0x88/+0x10
}
for va, expected in EXPECTED.items():
    offset = va - 0x1000
    actual = data[offset:offset + len(expected) // 2].hex()
    if not (actual == expected):
        raise AssertionError((hex(va), actual, expected))
    print("%#x %s" % (va, expected))

# The complete slot-0x70 call-to-strlen sequence contains no test/branch.
sequence = (
    "ff5070"          # 0x5d2e792 call *0x70(%rax)
    "4c8b6b08"        # 0x5d2e795 save input length
    "4889c7"          # 0x5d2e799 pass returned name to strlen
    "4989c4"          # 0x5d2e79c save returned name for memcmp
    "e8dc226c00"      # 0x5d2e79f call strlen
    "4939c5"          # 0x5d2e7a4 compare lengths
)
start = 0x5D2E792 - 0x1000
if not (data[start:start + len(sequence) // 2].hex() == sequence):
    raise AssertionError()
print("slot-0x70 call-to-strlen sequence: no null test")
print("artifact sha256:", DIGEST)
print("22 exact instruction sites plus slot-0x70 sequence matched")
print("FOCUSED STATIC CHECKS PASSED")
