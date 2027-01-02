"""RE-001 #3906. Borrowed vector inserts in node #115 with eight-byte and one-byte elements."""
import json
from pathlib import Path
import struct
import sys

import capstone


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path[:0] = ["research/work-items/RE-001-foundation-insert-2dc17f0",
                "research/work-items/RE-001-node115-foundation-lock-sender-scope",
                "research/work-items/RE-008-node115-l1map-entry-layouts", "tools"]
import census as c
import rebuild as lock
from verify import rel32_callers
from vaults_registry_i3925 import load, upsert_windows

OTHER = 0x2dc4cf0
MESSAGE, LOC = 0x9171a2, 0x649cc08
FREE, EXPECT = 0x64df4a0, 0x64df770
WORDS = [0x5b73c90, 0x51df460, FREE, 0x51df460, 0x57fa9a0, 0x5160330, 0x57ed940,
        FREE, FREE, 0x51df460, FREE, 0x51df460, 0x51ee7a0, FREE, MESSAGE, LOC, EXPECT,
        MESSAGE, LOC, EXPECT, FREE, 0x63f0a50]


BYTES = [0x5b8ad60, 0x51df460, FREE, 0x51df460, 0x57f60d0, 0x5155810, 0x57ea250,
         FREE, FREE, 0x51df460, FREE, 0x51df460, 0x51efc30, FREE, MESSAGE, LOC, EXPECT,
         MESSAGE, LOC, EXPECT, FREE, 0x63f0a50]


def sites(t, start, expected):
    calls = rel32_callers(t.data, start)
    assert calls == expected
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for call in calls:
        parent, = [a for a, r in t.fdes.items() if a <= call < r["end"]]
        code = t.body(parent)
        inst = list(dis.disasm(code[:call+5-parent], parent))[-1]
        assert inst.address == call and inst.bytes[0] == 0xe8
        assert c.destination(inst.bytes, call, 1) == start
        print("caller", hex(parent), hex(call), t.read(call-25, 30).hex())
    return calls


def helpers(t, refs, dests):
    for i, (code, fields, names) in refs.items():
        addr = dests[i]
        target = t.body(addr)
        print("helper", hex(addr), len(code), len(target), c.sha(code), c.sha(target))
        if len(code) == len(target):
            mask = {r["offset"]+j for r in fields for j in range(4)}
            diff = [j for j, (x, y) in enumerate(zip(code, target)) if j not in mask and x != y]
            print("fields", len(fields), "outside differences", len(diff), diff[:8])
            if diff:
                continue
            assert c.operands(target) == {f["offset"]: f["kind"] for f in fields}
            for field, name in zip(fields, names, strict=True):
                off = field["offset"]
                print("  ", off, name, hex(c.destination(target, addr, off)))
    assert refs[4][0] == t.body(dests[4])


def main():
    if not __debug__ or sys.argv[2:] not in ([], ["--register"]):
        raise SystemExit("check.py BUILD_ROOT [--register], assertions required")
    root = Path(sys.argv[1])
    t = lock.Target()
    assert lock.SHA == c.SHA
    print("node115", c.SHA, "capstone", capstone.__version__, "pyelftools", c.elftools.__version__)
    registry = load()
    words = check(t, root, registry, 0x4dd7d50, 0x4dd8444, WORDS, [0x5584176, 0x5587286],
                  "first", "repeat", "", 8)
    small = check(t, root, registry, 0x4ddb030, 0x4ddb71c, BYTES, [0x5a36dfd, 0x5a36ea1],
                  "byte1", "byte2", "byte-", 1)
    assert not c.compare(0x4ddb030, t.body(0x4ddb030), words[0], words[1], WORDS)
    assert not c.compare(0x4dd7d50, t.body(0x4dd7d50), small[0], small[1], BYTES)
    print("swapping the two element sizes fails both comparisons")


def check(t, root, registry, start, end, dests, expected, first_dir, second_dir, prefix, width):
    calls = sites(t, start, expected)
    first = c.extract(root, first_dir)
    assert first == c.extract(root, second_dir)
    code, fields, symbol, names, lsda, cie, fde, refs, locations = first
    assert locations == {15: c.LOCATION, 18: c.LOCATION}
    for slot in [LOC, c.LOCATION]:
        path = t.read(t.relative[slot], 24)
        assert path == b"base/src/l1_map/entry.rs"
        assert t.read(slot, 24) == struct.pack("<QQII", 0, 24, 64, 17)
        print("index", hex(slot), hex(t.relative[slot]), path, 64, 17)
    assert t.read(MESSAGE, 20) == b"Out of bounds access"
    assert t.relative[FREE] == 0x635de30 and t.relative[EXPECT] == 0x1680bd0
    assert t.plt_import(dests[-1]).split("@")[0] == "_Unwind_Resume"
    assert c.operands(code) == {f["offset"]: f["kind"] for f in fields}
    frame = t.fdes[start]
    assert frame["end"] == end and frame["section"] == ".text"
    target = t.body(start)
    assert c.operands(target) == c.operands(code)
    assert c.compare(start, target, code, fields, dests)
    source_names = {}
    for field, name, dest in zip(fields, names, dests, strict=True):
        assert source_names.setdefault(name, dest) == dest
        print("operand", field["offset"], field["kind"], hex(dest), name)
    tc, tf = (c.record(t.data, t.offset(frame[key])) for key in ["cie", "fde"])
    assert tc[:19]+tc[23:] == cie[:19]+cie[23:]
    assert tf[12:17] == fde[12:17] == struct.pack("<IB", len(code), 4)
    assert tf[21:].rstrip(b"\0") == fde[21:].rstrip(b"\0")
    assert t.read(frame["lsda"], len(lsda)) == lsda
    print("CIE", cie.hex(), tc.hex(), "FDE", fde.hex(), tf.hex(), "LSDA", lsda.hex())
    helpers(t, refs, dests)
    other, old_fields, _, _, old_table, *_ = c.extract(root, "control")
    assert c.compare(OTHER, t.body(OTHER), other, old_fields, c.DESTINATIONS["vector"])
    assert t.read(t.fdes[OTHER]["lsda"], len(old_table)) == old_table
    assert len(other) == 1773 and not c.compare(start, target, other, old_fields, dests)
    print("control", hex(OTHER), len(other), c.sha(other), "qualified only at earlier insert")
    for bad in [target[:-1], target+b"\0"]:
        assert not c.compare(start, bad, code, fields, dests)
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        assert not c.compare(start, bad, code, fields, dests)
    print("rejected short, long and", len(target), "single-byte mutations including fields")
    raw = sum(x == y for x, y in zip(code, target, strict=True))
    print(symbol, len(code), "raw", raw, "outside", len(code)-4*len(fields), c.sha(code), c.sha(target))
    record = dict(target_sha256=c.SHA, frame=frame, target_body_sha256=c.sha(target),
                  source_body_sha256=c.sha(code), symbol=symbol, relocations=fields,
                  destinations=dests, references=names, calls=calls, lsda=lsda.hex(),
                  raw_equal_bytes=raw, unmasked_equal_bytes=len(code)-4*len(fields))
    ev, binary = HERE / (prefix+"record.json"), HERE / (prefix+"body.bin")
    row = dict(id=f"node115-foundation-vector-insert-{start:x}", component="foundation",
               label=f"L1Map insert, unsigned word and Vec of {width}-byte elements, occupied insert inlined",
               target="node115", start=start, end=end, target_body_sha256=c.sha(target),
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=c.sha(code)),
               source_kind="rustc 1.95.0 ThinLTO L1Map vector layout with borrowed vacant index",
               boundary_basis="Complete .text FDE, two decoded calls, CFI and LSDA",
               evidence=str(ev), relocations=dict(path=str(ev), pointer=["relocations"]))
    files = {ev: (json.dumps(record, indent=2)+"\n").encode(), binary: code}
    pins = {str(k): c.sha(v) for k, v in files.items()}
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < end and w["end"] > start]
    if "--register" in sys.argv:
        assert not overlaps or overlaps == [row]
        for path, value in files.items():
            path.write_bytes(value)
        upsert_windows([row], shard="research/byte-windows/fp-foundation.json", evidence=pins)
    else:
        assert overlaps == [row]
        assert _strict_all(path.read_bytes() == value for path, value in files.items())
        assert _strict_all(registry["evidence_sha256"][k] == v for k, v in pins.items())
    return code, fields


if __name__ == "__main__":
    main()
