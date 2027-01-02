"""RE-001 #3906. Rebuild and compare a sender replacement in the #115 L1Map."""
import json
from pathlib import Path
import struct
import subprocess
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-header-index")
import verify as index

arc = index.arc
arc.OUT = Path("work/re001-subscriber-insert")
CALLER, INSERT = 0x57e7720, 0x4dd6a10
SLOW = ("9drop_slow", 0x64e5b80, 0x5a8bd00)
index.FIELDS[CALLER] = {
    32: ("6insert", INSERT, None), 63: ("5close", 0x581b8c0, None),
    160: SLOW, 188: SLOW, 196: arc.RESUME, 202: arc.PANIC,
}
MSG, LOC, CMP = 0x9171a2, 0x649cc08, 0x64dfb50
EXPECT = ("expect_failed", 0x64df770, 0x1680bd0)
ITER = ("IntoIter", 0x5251260, None)
ROWS = ("rows..Subscriber$RP$$u5d$", 0x57d8c40, None)
ROW = ("rows..Subscriber$GT$", 0x4df9ff0, None)
MESSAGE, LOCATION = ("anon.", MSG, None), ("anon.", LOC, None)
FIELDS = {
    206: ("SpecFromIter", 0x5b6ebc0, None), 315: ITER,
    374: ("binary_search_by", 0x57f7020, None), 461: ("BTreeMap", 0x5156af0, None),
    633: ("insert_mut", 0x57e9a90, None), 786: ITER, 822: ROWS, 833: ROWS,
    861: arc.FREE, 924: ("memcmp", CMP, None), 1226: ("insert_entry", 0x51f0490, None),
    1299: MESSAGE, 1306: LOCATION, 1317: EXPECT,
    1324: MESSAGE, 1331: LOCATION, 1342: EXPECT, 1363: ROWS,
    1396: arc.FREE, 1404: arc.PANIC, 1485: ROW, 1493: arc.PANIC, 1506: ROW,
    1514: arc.RESUME, 1520: arc.PANIC,
}


def memcmp_slot(img, slot):
    elf = arc.ELFFile(arc.BytesIO(img.data))
    table = elf.get_section_by_name(".rela.dyn")
    symbols = elf.get_section(table["sh_link"])
    info, = [i for p, i, a in struct.iter_unpack("<QQq", table.data()) if p == slot and a == 0]
    assert info & 0xffffffff == 6 and symbols.get_symbol(info >> 32).name == "memcmp"


def offsets(src, pc):
    return sorted(o-pc for o in src.fields if pc <= o < src.frames[pc]["end"])


def compare(src, t, seen):
    pc = seen[INSERT]
    a, b = src.body(pc), t.body(INSERT)
    name, size = src.functions[pc]
    assert "L1Map" in name and "6insert" in name
    assert size == len(a) == len(b) == 0x4dd7004 - INSERT
    assert offsets(src, pc) == sorted(FIELDS)
    print("insert", hex(pc), name, arc.digest(a), hex(INSERT), arc.digest(b))
    c, l = index.metadata(src, pc)
    tc, tl = index.metadata(t, INSERT)
    assert c.rstrip(b"\0") == tc.rstrip(b"\0") and l == tl
    print("FDE", hex(t.frames[INSERT]["fde"]), "CFI", c.hex(), tc.hex(), "LSDA", l.hex())
    md = arc.capstone.Cs(arc.capstone.CS_ARCH_X86, arc.capstone.CS_MODE_64)
    md.detail = True
    for image, start, body in ((src, pc, a), (t, INSERT, b)):
        text = arc.ELFFile(arc.BytesIO(image.data)).get_section_by_name(".text")
        assert text["sh_addr"] <= start < start+size <= text["sh_addr"]+text["sh_size"]
        instructions = list(md.disasm(body, start))
        assert sum(i.size for i in instructions) == size
        fields = [i.address-start+(i.imm_offset if i.mnemonic == "call" and i.imm_size == 4
                                  else i.disp_offset) for i in instructions
                  if (i.mnemonic == "call" and i.imm_size == 4) or "rip" in i.op_str]
        assert fields == sorted(FIELDS)
    bindings, rels = [], []
    for off, (tag, dest, ref) in FIELDS.items():
        kind, symbol, sym, add = src.fields[pc+off]
        value = arc.destination(a, pc, off)
        assert seen.setdefault(dest, value) == value
        assert arc.destination(b, INSERT, off) == dest
        if dest in (MSG, LOC):
            assert kind == 2 and add == -4 and sym == value
        elif dest == CMP:
            assert kind == 9 and add == -4
            memcmp_slot(src, value)
            memcmp_slot(t, dest)
        elif ref is not None:
            assert kind == 9 and add == -4 and src.slots[value] == sym and t.slots[dest] == ref
            assert sym in src.frames and ref in t.frames
        elif dest == arc.RESUME[1]:
            assert kind == 4 and add == -4
            for image, addr in ((src, value), (t, dest)):
                j = image.read(addr, 6)
                assert j[:2] == b"\xff\x25" and image.plt[arc.destination(j, addr, 2)] == tag
        else:
            assert kind == 4 and sym+add+4 == value and a[off-1] == 0xe8
            assert value in src.frames and dest in t.frames
            symbol = symbol or src.functions[value][0]
        assert tag in symbol
        rels.append(dict(offset=off, width=4, kind=kind, addend=add))
        bindings.append(dict(symbol=symbol, source=value, target=dest, relative_addend=ref))
        print("operand", off, kind, add, symbol, hex(value), hex(dest), hex(ref) if ref else "-")
    for image, msg, loc in ((src, seen[MSG], seen[LOC]), (t, MSG, LOC)):
        assert image.read(msg, 20) == b"Out of bounds access"
        assert image.read(loc, 24) == struct.pack("<QQII", 0, 24, 64, 17)
        assert image.read(image.slots[loc], 24) == b"base/src/l1_map/entry.rs"
        print("panic", hex(msg), hex(loc), hex(image.slots[loc]), 64, 17)

    mask = {o+i for o in FIELDS for i in range(4)}

    def accepts(x):
        return (len(x) == size and all(x[i] == a[i] for i in range(size) if i not in mask)
                and all(arc.destination(x, INSERT, o) == field[1] for o, field in FIELDS.items()))

    assert accepts(b) and not accepts(b[:-1]) and not accepts(b+b"\0")
    for i in range(size):
        bad = bytearray(b)
        bad[i] ^= 1
        assert not accepts(bad)
    raw = sum(x == y for x, y in zip(a, b))
    print("raw", raw, size, "outside", size-len(mask), "rejected short, long and flips", size)
    return a, dict(start=INSERT, end=INSERT+size, symbol=name, relocations=rels, bindings=bindings,
                   source_body_sha256=arc.digest(a), target_body_sha256=arc.digest(b),
                   raw_equal_bytes=raw, unmasked_equal_bytes=size-len(mask))


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Run check.py [--register] with assertions enabled")
    t = arc.Image(arc.prior.target_data())
    assert arc.digest(t.data) == arc.SHA
    print("node115", arc.SHA, "pyelftools", arc.elftools.__version__, "capstone", arc.capstone.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    src, repeat, control = map(arc.Build, ("first", "repeat", "control"))
    assert src.data == repeat.data
    print("two equal builds", arc.digest(src.data), "control", arc.digest(control.data))
    parent, call = 0x4fca1c0, 0x4fca396
    md = arc.capstone.Cs(arc.capstone.CS_ARCH_X86, arc.capstone.CS_MODE_64)
    ins = list(md.disasm(t.body(parent)[:call-parent+5], parent))[-1]
    assert ins.address == call and ins.bytes[0] == 0xe8 and arc.destination(ins.bytes, call, 1) == CALLER
    print("caller", hex(parent), hex(call), t.read(call-31, 36).hex())
    entry, = [p for p, (name, _) in src.functions.items() if "9subscribe" in name]
    seen = {CALLER: entry}
    wrapper, context = index.scan(src, t, CALLER, seen)
    a, rec = compare(src, t, seen)
    old, = [p for p, (name, _) in control.functions.items() if "L1Map" in name and "6insert" in name]
    body = control.body(old)
    assert len(body) == len(a) and offsets(control, old) == sorted(FIELDS)
    mask = {o+i for o in FIELDS for i in range(4)}
    diff = [i for i in range(len(a)) if i not in mask and body[i] != a[i]]
    assert diff == [*range(578, 590), 592]
    print("inlined add", arc.digest(body), diff, body[576:600].hex(), a[576:600].hex())
    for dest, addr in sorted(seen.items()):
        if dest in (CALLER, INSERT, LOC, MSG, CMP, arc.RESUME[1]):
            continue
        if dest in t.slots:
            addr, dest = src.slots[addr], t.slots[dest]
        x, y = src.body(addr), t.body(dest)
        print("helper", hex(dest), len(x), len(y), arc.digest(x), arc.digest(y))
        if len(x) == len(y):
            fields = offsets(src, addr)
            skip = {o+i for o in fields for i in range(4)}
            d = [i for i in range(len(x)) if i not in skip and x[i] != y[i]]
            print("fields", fields, "outside differences", len(d), d[:6])
    binary, ev = HERE / "bodies.bin", HERE / "windows.json"
    row = dict(id="node115-foundation-subscriber-insert-4dd6a10", component="foundation",
               label="L1Map insert, 20-byte key and sender with four-byte tag", target="node115",
               start=INSERT, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=arc.digest(a)),
               source_kind="rustc 1.95.0 ThinLTO L1Map with sender layout witness",
               boundary_basis="Complete .text FDE, matched caller, CFI and LSDA",
               evidence=str(ev), relocations=dict(path=str(ev), pointer=["insert", "relocations"]))
    result = dict(target_sha256=arc.SHA, insert=rec, caller_control=context, caller_offset=len(a))
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: a+wrapper}
    pins = {str(k): arc.digest(v) for k, v in files.items()}
    registry = arc.load()
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < rec["end"] and w["end"] > INSERT]
    if "--register" in sys.argv:
        assert not overlaps or overlaps == [row]
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows([row], shard=arc.SHARD, evidence=pins)
    else:
        assert overlaps == [row]
        assert _strict_all(path.read_bytes() == data for path, data in files.items())
        assert _strict_all(registry["evidence_sha256"][k] == v for k,v in pins.items())


if __name__ == "__main__":
    main()
