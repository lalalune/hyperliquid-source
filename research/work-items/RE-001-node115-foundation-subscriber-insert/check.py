"""RE-001 #3906. Rebuild and compare a sender replacement in the #115 L1Map."""
import json
from pathlib import Path
import struct
import subprocess
import sys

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
    if not (info & 0xffffffff == 6 and symbols.get_symbol(info >> 32).name == "memcmp"):
        raise AssertionError()


def offsets(src, pc):
    return sorted(o-pc for o in src.fields if pc <= o < src.frames[pc]["end"])


def compare(src, t, seen):
    pc = seen[INSERT]
    a, b = src.body(pc), t.body(INSERT)
    name, size = src.functions[pc]
    if not ("L1Map" in name and "6insert" in name):
        raise AssertionError()
    if not (size == len(a) == len(b) == 0x4dd7004 - INSERT):
        raise AssertionError()
    if not (offsets(src, pc) == sorted(FIELDS)):
        raise AssertionError()
    print("insert", hex(pc), name, arc.digest(a), hex(INSERT), arc.digest(b))
    c, l = index.metadata(src, pc)
    tc, tl = index.metadata(t, INSERT)
    if not (c.rstrip(b"\0") == tc.rstrip(b"\0") and l == tl):
        raise AssertionError()
    print("FDE", hex(t.frames[INSERT]["fde"]), "CFI", c.hex(), tc.hex(), "LSDA", l.hex())
    md = arc.capstone.Cs(arc.capstone.CS_ARCH_X86, arc.capstone.CS_MODE_64)
    md.detail = True
    for image, start, body in ((src, pc, a), (t, INSERT, b)):
        text = arc.ELFFile(arc.BytesIO(image.data)).get_section_by_name(".text")
        if not (text["sh_addr"] <= start < start+size <= text["sh_addr"]+text["sh_size"]):
            raise AssertionError()
        instructions = list(md.disasm(body, start))
        if not (sum(i.size for i in instructions) == size):
            raise AssertionError()
        fields = [i.address-start+(i.imm_offset if i.mnemonic == "call" and i.imm_size == 4
                                  else i.disp_offset) for i in instructions
                  if (i.mnemonic == "call" and i.imm_size == 4) or "rip" in i.op_str]
        if not (fields == sorted(FIELDS)):
            raise AssertionError()
    bindings, rels = [], []
    for off, (tag, dest, ref) in FIELDS.items():
        kind, symbol, sym, add = src.fields[pc+off]
        value = arc.destination(a, pc, off)
        if not (seen.setdefault(dest, value) == value):
            raise AssertionError()
        if not (arc.destination(b, INSERT, off) == dest):
            raise AssertionError()
        if dest in (MSG, LOC):
            if not (kind == 2 and add == -4 and sym == value):
                raise AssertionError()
        elif dest == CMP:
            if not (kind == 9 and add == -4):
                raise AssertionError()
            memcmp_slot(src, value)
            memcmp_slot(t, dest)
        elif ref is not None:
            if not (kind == 9 and add == -4 and src.slots[value] == sym and t.slots[dest] == ref):
                raise AssertionError()
            if not (sym in src.frames and ref in t.frames):
                raise AssertionError()
        elif dest == arc.RESUME[1]:
            if not (kind == 4 and add == -4):
                raise AssertionError()
            for image, addr in ((src, value), (t, dest)):
                j = image.read(addr, 6)
                if not (j[:2] == b"\xff\x25" and image.plt[arc.destination(j, addr, 2)] == tag):
                    raise AssertionError()
        else:
            if not (kind == 4 and sym+add+4 == value and a[off-1] == 0xe8):
                raise AssertionError()
            if not (value in src.frames and dest in t.frames):
                raise AssertionError()
            symbol = symbol or src.functions[value][0]
        if not (tag in symbol):
            raise AssertionError()
        rels.append(dict(offset=off, width=4, kind=kind, addend=add))
        bindings.append(dict(symbol=symbol, source=value, target=dest, relative_addend=ref))
        print("operand", off, kind, add, symbol, hex(value), hex(dest), hex(ref) if ref else "-")
    for image, msg, loc in ((src, seen[MSG], seen[LOC]), (t, MSG, LOC)):
        if not (image.read(msg, 20) == b"Out of bounds access"):
            raise AssertionError()
        if not (image.read(loc, 24) == struct.pack("<QQII", 0, 24, 64, 17)):
            raise AssertionError()
        if not (image.read(image.slots[loc], 24) == b"base/src/l1_map/entry.rs"):
            raise AssertionError()
        print("panic", hex(msg), hex(loc), hex(image.slots[loc]), 64, 17)

    mask = {o+i for o in FIELDS for i in range(4)}

    def accepts(x):
        return (len(x) == size and all(x[i] == a[i] for i in range(size) if i not in mask)
                and all(arc.destination(x, INSERT, o) == field[1] for o, field in FIELDS.items()))

    if not (accepts(b) and not accepts(b[:-1]) and not accepts(b+b"\0")):
        raise AssertionError()
    for i in range(size):
        bad = bytearray(b)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    raw = sum(x == y for x, y in zip(a, b))
    print("raw", raw, size, "outside", size-len(mask), "rejected short, long and flips", size)
    return a, dict(start=INSERT, end=INSERT+size, symbol=name, relocations=rels, bindings=bindings,
                   source_body_sha256=arc.digest(a), target_body_sha256=arc.digest(b),
                   raw_equal_bytes=raw, unmasked_equal_bytes=size-len(mask))


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Run check.py [--register] with assertions enabled")
    t = arc.Image(arc.prior.target_data())
    if not (arc.digest(t.data) == arc.SHA):
        raise AssertionError()
    print("node115", arc.SHA, "pyelftools", arc.elftools.__version__, "capstone", arc.capstone.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    src, repeat, control = map(arc.Build, ("first", "repeat", "control"))
    if not (src.data == repeat.data):
        raise AssertionError()
    print("two equal builds", arc.digest(src.data), "control", arc.digest(control.data))
    parent, call = 0x4fca1c0, 0x4fca396
    md = arc.capstone.Cs(arc.capstone.CS_ARCH_X86, arc.capstone.CS_MODE_64)
    ins = list(md.disasm(t.body(parent)[:call-parent+5], parent))[-1]
    if not (ins.address == call and ins.bytes[0] == 0xe8 and arc.destination(ins.bytes, call, 1) == CALLER):
        raise AssertionError()
    print("caller", hex(parent), hex(call), t.read(call-31, 36).hex())
    entry, = [p for p, (name, _) in src.functions.items() if "9subscribe" in name]
    seen = {CALLER: entry}
    wrapper, context = index.scan(src, t, CALLER, seen)
    a, rec = compare(src, t, seen)
    old, = [p for p, (name, _) in control.functions.items() if "L1Map" in name and "6insert" in name]
    body = control.body(old)
    if not (len(body) == len(a) and offsets(control, old) == sorted(FIELDS)):
        raise AssertionError()
    mask = {o+i for o in FIELDS for i in range(4)}
    diff = [i for i in range(len(a)) if i not in mask and body[i] != a[i]]
    if not (diff == [*range(578, 590), 592]):
        raise AssertionError()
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
        if not (not overlaps or overlaps == [row]):
            raise AssertionError()
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows([row], shard=arc.SHARD, evidence=pins)
    else:
        if not (overlaps == [row]):
            raise AssertionError()
        if not (all(path.read_bytes() == data for path, data in files.items())):
            raise AssertionError()
        if not (all(registry["evidence_sha256"][k] == v for k,v in pins.items())):
            raise AssertionError()


if __name__ == "__main__":
    main()
