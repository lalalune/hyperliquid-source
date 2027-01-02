"""Compare independent guard callback objects against the node 115 text and parent edges."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct

if not __debug__:
    raise RuntimeError("Checks require a Python interpreter without -O")

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VTPIN = "ec6678576e635266a696e61f50b971d788af380287a4912d7ca3d9714bc52936"
VT = Path("research/work-items/RE-002-node115-tokio-error-vtables/compare.py")
assert hashlib.sha256(VT.read_bytes()).hexdigest() == VTPIN
spec = importlib.util.spec_from_file_location("vt", VT)
vt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vt)

GUARD = "4core3ops8function6FnOnce9call_once17h"
RESERVE = "9hashbrown3raw21RawTable$LT$T$C$A$GT$14reserve_rehash17h"
INSERT = "9hashbrown3map28HashMap$LT$K$C$V$C$S$C$A$GT$6insert17h"
DROP = "5alloc4sync16Arc$LT$T$C$A$GT$9drop_slow17h"
PROOF = 0x1453580
BRANCHES = [(0x1434B30, 0x1434C70, 0x64DF7F8, 0x1437150),
            (0x1447580, 0x14476C0, 0x64DFB40, 0x144D6B0)]


def load(root, binary):
    def select(name):
        return next((s for s in (GUARD, RESERVE, INSERT, DROP) if s in name), None)

    deps = root / "release/deps"
    name, = {p.name.split(".")[0] for p in sorted(deps.glob(binary + "-*.alloy_trie-*.o"))}
    files = sorted(deps.glob(name + ".*.o"))
    return vt.objects(files, select)


def find(objects, family, size):
    result, = ((m, c) for m, c in objects if m["family"] == family and len(c) == size)
    return result


def field(unit, offset, kind, other):
    row, = (r for r in unit[0]["relocations"] if r["offset"] == offset)
    assert row["addend"] == -4 and row["kind"] == kind and row["width"] == 4
    assert row["symbol"].removeprefix(".text.") == other[0]["symbol"]


def rip(native, base, offset):
    return base + offset + 4 + struct.unpack_from("<i", native, offset)[0]


def compare(t, addr, unit):
    metadata, code = unit
    native = t.body(addr)
    fields = vt.bare(metadata["relocations"])
    result = vt.compare(code, native, fields)
    assert result["relocation_qualified"]
    return dict(start=addr, end=addr + len(native), target_body_sha256=vt.digest(native),
                source_body_sha256=vt.digest(code), relocations=fields, comparison=result)


def locate(t, unit, expected, count):
    """Require every equal-size FDE hit in .text to have the same candidate family."""
    fields = vt.bare(unit[0]["relocations"])
    code = unit[1]
    base = t.text["sh_addr"]
    frames = [a for a, z in t.frames.items()
              if z-a == len(code) and base <= a < z <= base + t.text["sh_size"]]
    hits = sorted(a for a in frames if vt.compare(code, t.body(a), fields)["relocation_qualified"])
    assert len(frames) == count and hits == expected
    print(f"{len(code)} bytes, {len(frames)} same-size FDEs, hits", *map(hex, hits))
    return dict(size=len(code), checked=len(frames), matches=hits)


def parent(t, addr, reserve, guard, site, stride):
    """The PC32 LEA installs the callback and the next two stores record pointer and stride."""
    field(reserve, site, 2, guard)
    native = t.body(addr)
    assert native[site-3:site] == bytes.fromhex("488d05")
    assert native[site+4:site+14] == bytes.fromhex("488944242848c7442430")
    assert struct.unpack_from("<I", native, site+14)[0] == stride
    child = rip(native, addr, site)
    broken = bytearray(native)
    broken[site] ^= 1
    assert rip(broken, addr, site) != child
    result = compare(t, addr, reserve)
    result.update(callback=child, operand=site, stride=stride)
    return result


def verify(root):
    t = vt.Image(Path("artifacts/node/115/hl-node"), TARGET)
    rows = load(root, "trie_guards")
    direct = load(root, "direct")
    proof, branch = find(rows, GUARD, 22), find(rows, GUARD, 21)
    assert ".alloy_trie-" in proof[0]["object"] and ".trie_guards-" in branch[0]["object"]
    assert not proof[0]["relocations"]
    slots = find(rows, DROP, 61)
    field(branch, 16, 9, slots)
    assert len(branch[0]["relocations"]) == 1
    controls = [locate(t, proof, [PROOF], 60), locate(t, branch, [u for u, *_ in BRANCHES], 234)]
    insert = find(rows, INSERT, 771)
    proof_table = find(rows, RESERVE, 1664)
    branches = find(rows, RESERVE, 1848)
    field(insert, 0x2b7, 9, proof_table)
    insert_slot = rip(t.body(0x1454470), 0x1454470, 0x2b7)
    assert insert_slot == 0x64dfc10 and t.rel[insert_slot] == 0x14536c0
    tables = [parent(t, 0x14536c0, proof_table, proof, 0x3c8, 72)]
    assert tables[0]["callback"] == PROOF
    helpers = [compare(t, 0x1454470, insert)]
    records = [dict(compare(t, PROOF, proof), source_offset=0, parent=0x14536c0)]
    assert proof[1] == t.body(PROOF)
    assert [(x["offset"], x["symbol"]) for x in slots[0]["relocations"]] == [
        (25, "_rjem_sdallocx"), (55, "_rjem_sdallocx")]
    for addr, caller, slot, drop in BRANCHES:
        table = parent(t, caller, branches, branch, 0x3d8, 88)
        assert table["callback"] == addr
        tables.append(table)
        native = t.body(addr)
        assert native[14:16] == bytes.fromhex("ff25") and rip(native, addr, 16) == slot
        assert t.rel[slot] == drop
        broken = bytearray(native)
        broken[16] ^= 1
        assert rip(broken, addr, 16) != slot
        assert all(rip(t.body(drop), drop, p) == 0x64df4a0 for p in (25, 55))
        assert t.rel[0x64df4a0] == 0x635de30
        helpers.append(compare(t, drop, slots))
        record = compare(t, addr, branch)
        assert record["comparison"]["raw_difference_offsets"] == list(range(16, 20))
        records.append(dict(record, source_offset=len(proof[1]), parent=caller, got=slot, drop_slow=drop))

    for record, unit in zip(records, (proof, branch, branch)):
        code = unit[1]
        native = t.body(record["start"])
        fields = record["relocations"]
        assert not vt.compare(code, t.read(t.text, record["start"]+1, len(code)), fields)["relocation_qualified"]
        vt.negative_controls(code, native, fields)
        print(hex(record["start"]), record["comparison"]["raw_equal_bytes"], "/", len(code),
              "raw,", len(fields), "open fields, parent", hex(record["parent"]))

    alternative = find(direct, GUARD, 20)
    alternative_parent = find(direct, RESERVE, 1795)
    field(alternative_parent, 0x3c8, 2, alternative)
    field(alternative, 15, 4, find(direct, DROP, 61))
    assert len(alternative[1]) != len(branch[1]) and find(direct, GUARD, 22)[1] == proof[1]
    print("Direct driver control, proof unchanged, Arc callback and parent", len(alternative[1]),
          len(alternative_parent[1]))
    print("Rejected 56 literal flips, two field omissions, three shifts and five redirected operands")
    report = dict(target_sha256=TARGET, records=records, searches=controls, parent_checks=tables,
                  helper_checks=helpers, direct_control=dict(callback_bytes=len(alternative[1]),
                  callback_sha256=vt.digest(alternative[1]), parent_bytes=len(alternative_parent[1]),
                  parent_sha256=vt.digest(alternative_parent[1]), relocations=vt.bare(alternative[0]["relocations"])))
    return {"records.json": json.dumps(report, sort_keys=True, indent=2).encode() + b"\n",
            "bodies.bin": proof[1] + branch[1]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target_dir", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, data in verify(args.target_dir).items():
        if args.write:
            (HERE/name).write_bytes(data)
        assert data == (HERE/name).read_bytes(), name
        print(vt.digest(data), name)
