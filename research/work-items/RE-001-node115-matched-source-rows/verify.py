#!/usr/bin/env python3
"""Check two #115 functions against compiled bodies that are already in this repository (static, offline).

usage: verify.py [--write] [--controls]
Every differing byte must lie in a relocation field of the compiled body, and every field of the target must resolve to the
address recorded in records.json. Text, number and callee of each field are compared with what the harness source uses there."""
import hashlib
import json
import struct
import sys
from pathlib import Path

EXPECTED_OFFLINE_LOG_EXACT = ['0x3671530 489 bytes, 458 raw equal, 32 relocation bytes, 0 other', '0x298a000 322 bytes, 278 raw equal, 44 relocation bytes, 0 other', '811 controls rejected']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = ITEMS.parent.parent
NODE = ROOT / "artifacts/node/115/hl-node"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FUNCTIONS = [
    (0x3671530, "RE-001-i3922-margin-band-3671530"),
    (0x298A000, "RE-001-i3922-evm-rpc-tx-sig-flatten-298a000"),
]
# What the harness uses at each field, in order: a number, a text, or (stand-in callee, its address in #115).
OPERANDS = {
    0x3671530: [("AssetMeta::margin_view", 0x3C43150), 3.0, ("drop_in_place<NodeError>", 0x36DAE30), 0.05, 3.0, 1.0, 0.03, 0.25],
    0x298A000: [("ser_inner", 0x2961FA0), "r", ("ser_u256", 0x25B3530), "s", ("ser_u256", 0x25B3530), "yParity",
                ("ser_opt_u64", 0x250EFB0), "v", ("ser_opt_u64", 0x250EFB0), "hash", ("ser_b256", 0x2595D80)],
}
GOT = {0x64E6DC0: 0x3C43150}  # slot with a RELATIVE relocation (evidence.json of the margin band packet)


def segments(image):
    base, count = struct.unpack_from("<Q", image, 32)[0], struct.unpack_from("<H", image, 56)[0]
    heads = [struct.unpack_from("<IIQQQQQQ", image, base + 56 * i) for i in range(count)]
    return [(h[3], h[2], h[5]) for h in heads if h[0] == 1]


def compare(target, body, start, fields):
    """Raw-equal, field and other differing bytes, plus the address each target field names."""
    masked = {i for f in fields for i in range(f["offset"], f["offset"] + f["width"])}
    equal = sum(a == b for a, b in zip(target, body))
    other = [i for i in range(len(target)) if target[i] != body[i] and i not in masked]
    names = [start + f["offset"] + 4 + struct.unpack_from("<i", target, f["offset"])[0] for f in fields]
    return equal, len(masked), other, names


def build():
    image = NODE.read_bytes()
    assert hashlib.sha256(image).hexdigest() == DIGEST, "wrong node binary"
    loads = segments(image)
    records, bodies = [], []
    for start, item in FUNCTIONS:
        body = bytes.fromhex((ITEMS / item / "body.hex").read_text())
        evidence = json.loads((ITEMS / item / "evidence.json").read_text())
        fields = evidence["compiled"]["relocations"]
        offset = next(start - va + off for va, off, size in loads if va <= start < va + size)
        target = image[offset:offset + len(body)]
        equal, masked, other, names = compare(target, body, start, fields)
        assert not other, (hex(start), other)
        read = lambda va, n: next(image[va - v + o:va - v + o + n] for v, o, size in loads if v <= va < v + size)
        assert len(names) == len(OPERANDS[start])
        for va, use in zip(names, OPERANDS[start]):
            if isinstance(use, float):
                assert struct.unpack("<d", read(va, 8))[0] == use, (hex(va), use)
            elif isinstance(use, str):
                assert read(va, len(use)) == use.encode(), (hex(va), use)
            else:
                assert GOT.get(va, va) == use[1], (hex(va), use)
        records.append(dict(
            start=start, end=start + len(body), length=len(body), item=item,
            target_body_sha256=hashlib.sha256(target).hexdigest(), body_sha256=hashlib.sha256(body).hexdigest(),
            raw_equal_bytes=equal, relocation_bytes=masked, other_differing_bytes=0,
            fields=[dict(offset=f["offset"], width=f["width"], kind=f["kind"], addend=f["addend"], symbol=f.get("symbol"),
                         target_va=hex(va), harness_operand=use[0] if isinstance(use, tuple) else use)
                    for f, va, use in zip(fields, names, OPERANDS[start])]))
        bodies.append((target, body, start, fields, names))
    return dict(target_sha256=DIGEST, records=records), bodies


def controls(bodies):
    """One flipped bit outside the fields and one changed destination per field must be noticed."""
    rejected = 0
    for target, body, start, fields, names in bodies:
        masked = {i for f in fields for i in range(f["offset"], f["offset"] + f["width"])}
        for i in range(len(target)):
            changed = bytearray(target)
            changed[i] ^= 1
            _, _, other, seen = compare(bytes(changed), body, start, fields)
            assert other == [i] if i not in masked else seen != names, (hex(start), i)
            rejected += 1
    return rejected


if __name__ == "__main__":
    result, data = build()
    text = json.dumps(result, indent=1) + "\n"
    path = HERE / "records.json"
    joined = b"".join(d[1] for d in data)
    if "--write" in sys.argv:
        path.write_text(text)
        (HERE / "bodies.bin").write_bytes(joined)
    assert (HERE / "bodies.bin").read_bytes() == joined, "bodies.bin is stale"
    assert path.read_text() == text, "records.json is stale"
    for r in result["records"]:
        print(f"{r['start']:#x} {r['length']} bytes, {r['raw_equal_bytes']} raw equal, {r['relocation_bytes']} relocation bytes, 0 other")
    if "--controls" in sys.argv:
        print(f"{controls(data)} controls rejected")
