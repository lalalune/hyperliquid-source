"""Place the RPC statistics row and its callees, also checking the live Rust test link."""
from functools import lru_cache
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ITEMS / "RE-008-node115-rpc-store-counters"))
import check as prior
import unwind_compare_115 as elf
from byte_progress import compare, digest, require

ROW, PAIR, DEC = prior.ROW, prior.PAIR, prior.DEC
CLOCK, LINE = 0x4E3F320, 0x14C37F0
# The old target order is independent of the new Rust builds. The generic
# decimal shim is gone. Follow the u64 formatter emitted by itoa itself.
GOALS = {
    **prior.GOALS,
    LINE: [0x14C3950, prior.COPY, 0x64E0008, 0x14C3950, 0x1533E80, 0x14C4D00, 0x64E0010, 0x14C4D00],
    CLOCK: [0x64E0990, 0x64E0F80, prior.FREE, 0x64E0020, 0x4E507B0, ROW,
            0x64E0F88, 0x14C3950, 0x1533E80, 0x14C4D00, prior.RESUME],
}
GOT = {
    **prior.GOT,
    0x64E0008: (0x154CE40, "metrics4Gate3due"),
    0x64E0010: (0x1533D60, "14write_all_cold"),
    0x64E0990: (0x1629690, "utc3Utc3now"),
    0x64E0F80: (0x1546570, "6Writer6rolled"),
    0x64E0020: (0x14C3B30, "5Liner3new"),
    0x64E0F88: (0x64FFE50, "metrics5FLUSH"),
}
DIRECT = {
    **prior.ROLES, ROW: "records3put", DEC: "itoa..private..Sealed$u20$for$u20$u64$GT$5write",
    0x14C3950: "5Liner4file", 0x1533E80: "9flush_buf",
    0x14C4D00: "drop_in_place$LT$std..io..error..Error",
    0x4E507B0: "drop_in_place$LT$base..records..Liner",
}
LOCATIONS = {0x64A1EE8: (510, 42), 0x64A1F00: (524, 42),
             0x649FFB8: (451, 52), 0x64A1A08: (224, 1)}
DATA = {prior.DIGITS: b"".join(b"%02d" % i for i in range(100)),
        prior.MSG: b"internal error: entered unreachable code",
        0x43B857: b"\xc0\0", 0x91B2B3: b"there should be an error"}


def role(dest):
    if dest in GOT:
        return 9, GOT[dest][1]
    if dest in DIRECT:
        return (9 if dest == prior.COPY else 4), DIRECT[dest]
    if dest == prior.DISPLAY:
        return 2, "Display"
    if dest == prior.TABLE:
        return 2, "fmt::Write vtable"
    if dest in LOCATIONS:
        return 2, "Location %d:%d" % LOCATIONS[dest]
    require(dest in DATA, f"unbound endpoint {dest:#x}")
    return 2, f"constant {dest:#x}"


def read(image, section, va, n):
    pos = image._offset(section, va)
    image._offset(section, va + n - 1)
    return image.data[pos:pos+n]


def import_at(image, address, name):
    # Resolve memcpy through its dynamic slot and _Unwind_Resume through its PLT entry.
    kind, section = 6, ".rela.dyn"
    if name == "_Unwind_Resume":
        jump = read(image, ".plt", address, 6)
        require(jump[:2] == b"\xff\x25", "resume jump")
        address = prior.destination(jump, address, 2)
        kind, section = 7, ".rela.plt"
    dyn = [n for n, _, _ in image._symtab(".dynsym", ".dynstr")]
    s = image.secs[section]
    rel = image.data[s["offset"]:s["offset"]+s["size"]]
    require([dyn[k >> 32] for pos, k, a in struct.iter_unpack("<QQq", rel)
             if pos == address and k & 0xffffffff == kind and a == 0] == [name], name)


def symbol(label):
    return label.removeprefix(".text.").removeprefix("unlikely.")


def bind(table, key, value):
    require(table.setdefault(key, value) == value, f"inconsistent binding {key:#x}")


def data_check(obj, label, dest, names, rel, local, addr):
    # Includes the four object table relocations, their RELATIVE slots in
    # the node and the original constant / Location bytes on both sides.
    prior.data_operand(obj, label, dest, names, rel)
    if dest in DATA:
        data = DATA[dest]
        require(read(local, ".rodata", addr, len(data)) == data, "linked constant")
    elif dest in LOCATIONS:
        _, size, line, col = struct.unpack("<QQII", read(local, ".data.rel.ro", addr, 24))
        path = int(local.slots[addr], 16)
        suffix = b"/src/lib.rs" if dest == 0x64A1A08 else b"/src/ser.rs"
        require((line, col) == LOCATIONS[dest] and
                read(local, ".rodata", path, size).endswith(suffix), "linked source location")
    elif dest == prior.TABLE:
        require(read(local, ".data.rel.ro", addr+8, 16) == struct.pack("<QQ", 24, 8), "adapter layout")
        for offset, target in prior.METHODS.items():
            require(local.slots[addr+offset] == names[target], "linked adapter method")
    else:
        require(dest == prior.DISPLAY and local.symbols[names[dest]] == addr, "Display adapter")


@lru_cache(maxsize=None)
def operand_offsets(start):
    data = prior.body(start)
    offsets = []
    for ins in prior.decode(data):
        off = ins.address + ins.size - 4
        if "rip" in ins.op_str:
            offsets.append(off)
        elif (ins.size >= 5 and ins.mnemonic.startswith(("j", "call")) and
              ins.op_str.startswith("0x")):
            dest = prior.destination(data, start, off)
            if not start <= dest < start + len(data):
                offsets.append(off)
    require([prior.destination(data, start, i) for i in offsets] == GOALS[start], "external edges")
    return offsets


def place(raw, start, fields, linked=None):
    goals = GOALS[start]
    require(len(raw) == prior.idx[start]["end"] - start, "whole function")
    require([f["offset"] for f in fields] == operand_offsets(start), "operand positions")
    b, last = bytearray(raw), 0
    for f, dest in zip(fields, goals, strict=True):
        off = f["offset"]
        require((f["kind"], f["role"]) == role(dest) and
                (f["width"], f["addend"], f["destination"]) == (4, -4, dest), "operand identity")
        require(last <= off <= len(raw)-4 and raw[off:off+4] == bytes(4), "object placeholder")
        base, goal = (start, dest) if linked is None else (linked[0], linked[1][dest])
        struct.pack_into("<i", b, off, goal-base-off-4)
        last = off + 4
    return bytes(b)


def row_edge(obj, funcs, caller, local):
    name, = [n for n in funcs if caller in n]
    (rel, label), = [(r, n) for r, n in prior.relocations(obj, funcs[name]) if "records3put" in n]
    off, pc = rel["r_offset"], local.symbols[name]
    raw = local.body(pc, funcs[name].data_size)
    key = symbol(label)
    require((rel["r_info_type"], rel["r_addend"]) == (4, -4) and raw[off-1] == 0xE8 and
            prior.destination(raw, pc, off) == local.symbols[key], "retained call to put")
    print("caller", caller, len(raw), hex(off-1), "-> put")
    return key


def frame_check(obj, name, node, start, local):
    section, = [i for names, i, offset, size in obj.functions()
                if name in names and offset == 0 and obj.sh[i][5] == size]
    have = obj.frame(section, 0)
    want = node.frame(start)
    require(not elf.differences(have, want), f"object unwind {start:#x}")
    if local:
        require(not elf.differences(local.frame(local.symbols[name]), want), f"linked unwind {start:#x}")
    return dict(cie=want["cie"].hex(), cfa=want["cfa"].hex(), personality=want["personality"],
                table=(want["lsda"] or b"").hex(), sites=want["sites"] or [])


def inspect_one(a, obj, fo, section, name, names, node, local, linked, offset):
    raw, target = section.data(), prior.body(a)
    require(len(target) == len(raw) == node.frame(a)["range"], f"extent at {a:#x}")
    frame = frame_check(fo, name, node, a, local)
    pc = local.symbols[name] if local else None
    code = local.body(pc, len(raw)) if local else None
    fields = []
    rels = prior.relocations(obj, section) if obj.get_section_by_name(".rela"+section.name) else []
    for (rel, label), dest in zip(rels, GOALS[a], strict=True):
        off = rel["r_offset"]
        typ, expected = role(dest)
        require((rel["r_info_type"], rel["r_addend"]) == (typ, -4),
                f"compiler field {a:#x}+{off:#x}")
        require(prior.destination(target, a, off) == dest, "node edge")
        actual = prior.destination(code, pc, off) if local else None
        if local:
            bind(linked, dest, actual)
        if dest in GOT:
            require(expected in label and prior.dyn[dest] == GOT[dest][0], "target GOT")
            if local:
                require(local.slots[actual] == label, "linked GOT")
                if dest in (0x64E13D8, 0x64E13E0):
                    size = 256 if dest == 0x64E13D8 else 16
                    require(read(local, ".rodata", local.symbols[label], size) ==
                            prior.read(GOT[dest][0], size), "escape table")
        elif dest in DIRECT:
            require(expected in label, f"role {expected}")
            if dest in (prior.COPY, prior.RESUME):
                if local:
                    import_at(local, actual, expected)
            else:
                key = symbol(label)
                bind(names, dest, key)
                if local:
                    require(local.symbols[key] == actual, "linked callee")
        else:
            data_check(obj, label, dest, names, rel, local, actual)
        fields.append(dict(offset=off, width=4, kind=typ, addend=-4,
                           role=expected, destination=dest))
    if local:
        require(place(raw, a, fields, (pc, linked)) == code, f"test link {a:#x}")
    require(place(raw, a, fields) == target, f"node placement {a:#x}")
    counts = compare(raw, target, fields)
    require(counts["relocation_qualified"], "unexplained difference")
    print(f"{a:#x} {len(raw)} bytes {len(fields)} fields", digest(raw), digest(target))
    return raw, dict(start=a, end=a+len(raw), source_offset=offset, source_body_sha256=digest(raw),
                     target_body_sha256=digest(target), comparison=counts, relocations=fields, **frame)

def inspect(folder):
    obj, funcs = prior.functions(folder)
    fo = elf.Object(next(sorted(folder.glob("hl.node.*.o"))).read_bytes())
    node = elf.Image(prior.raw, elf.TARGET_NAMES)
    local = elf.Image((folder / "hl").read_bytes())
    prior.caller_evidence()
    first = row_edge(obj, funcs, "4diag5stats", local)
    require(first == row_edge(obj, funcs, "4diag8write_at", local), "test uses a different writer")
    linked, names = {}, {ROW: first}
    bodies, records = bytearray(), []
    for a in prior.GOALS:
        name = names[a]
        b, record = inspect_one(a, obj, fo, funcs[name], name, names, node, local, linked, len(bodies))
        bodies.extend(b)
        records.append(record)
    # Liner::line is emitted in base. Recheck the exact call chain against
    # the separate timed-append packet, including both error drops.
    name = names[LINE]
    matches = []
    for path in sorted(folder.glob("hl.base-*.o")):
        aux = elf.Object(path.read_bytes())
        if any(name in ns for ns, *_ in aux.functions()):
            matches.append((ELFFile(io.BytesIO(path.read_bytes())), aux))
    require(len(matches) == 1, "line definition")
    base, aux = matches[0]
    sym, = base.get_section_by_name(".symtab").get_symbol_by_name(name)
    sec = base.get_section(sym["st_shndx"])
    b, rec = inspect_one(LINE, base, aux, sec, name, names, node, local, linked, len(bodies))
    append = ITEMS / "RE-001-node115-alt-line-writer-placements/records.json"
    old, = [r for r in json.loads(append.read_text())["records"] if r["start"] == LINE]
    require(old["prior_body_sha256"] == digest(b) and
            old["target_body_sha256"] == rec["target_body_sha256"], "timed append")
    bodies.extend(b)
    records.append(rec)
    require(len(set(linked.values())) == len(linked), "merged linked destinations")
    for dest in (prior.RES, 0x14CAC50):
        print("reserve", hex(dest), "local and target sizes", local.frame(linked[dest])["range"],
              node.frame(dest)["range"])
    print(len(records), "complete functions", len(bodies), "bytes",
          sum(len(r["relocations"]) for r in records), "fields")
    return bytes(bodies), dict(sha256=prior.SHA, records=records)


def clock(folder):
    node = elf.Image(prior.raw, elf.TARGET_NAMES)
    records = ITEMS / "RE-008-node115-clocked-consensus-records"
    old, = [r for r in json.loads((records / "census.json").read_text())["records"]
            if r["start"] == CLOCK]
    defs = {}
    for file in sorted(folder.glob("probe.probe.*.o")):
        data = file.read_bytes()
        o = elf.Object(data)
        for ns, i, off, n in o.functions():
            for name in ns:
                if "4diag5stats" in name or "records3put" in name:
                    defs[name] = (ELFFile(io.BytesIO(data)), o, i, n)
    name, = [n for n in defs if "4diag5stats" in n]
    obj, fo, index, n = defs[name]
    names = {}
    b, record = inspect_one(CLOCK, obj, fo, obj.get_section(index), name, names, node, None, {}, 0)
    start = old["source_offset"]
    require(b == (records / "bodies.bin").read_bytes()[start:start+n] and
            digest(b) == old["source_body_sha256"], "earlier clocked body")
    for r, s in zip(record["relocations"], old["relocations"], strict=True):
        require((r["offset"], r["kind"], r["destination"]) ==
                (s["offset"], s["type"], int(s["endpoint"], 16)), "clocked binding")
    print("clocked specialization with nested pairs", n, "bytes, row in this build", defs[names[ROW]][3])
    return b, record
