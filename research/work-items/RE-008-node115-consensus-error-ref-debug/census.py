"""RE-008 #3926. Place <&ConsensusError as Debug>::fmt (0x5a2c270) for node #115."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

import capstone
import numpy
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, END, TABLE = 0x5a2c270, 0x5a2d1f4, 0x938e30
TAGS = 46
# Sibling: the plain (non-reference) Debug method and its table, registered
# by RE-008-node115-error-debug.
PLAIN, PLAIN_END, PLAIN_TABLE = 0x2e30d40, 0x2e31cbf, 0x6162e4
GOT = {0x64dfad0: (0x167d950, "DebugStruct5field")}
PAD = 0x64078f8
CALLERS = {0x564a940: 0x564a710, 0x564ad25: 0x564a710, 0x5a8aab0: 0x5a8a880, 0x5a8ae95: 0x5a8a880}
REF = "_$LT$$RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt17"


def check(ok, why):
    if not ok:
        raise ValueError(why)


def load(path):
    return ELFFile(io.BytesIO(path.read_bytes()))


def function(folder, minimum=3000):
    found = []
    for path in sorted(folder.glob("probe.probe.*.o")):
        obj = load(path)
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if REF in sym.name and sym["st_size"] >= minimum:
                sec = obj.get_section(sym["st_shndx"])
                check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                      and sec["sh_size"] == sym["st_size"] and sec.name == ".text."+sym.name, sym.name)
                found.append((obj, sym.name, sec))
    return found


def simple_frame(obj, name):
    sec = obj.get_section_by_name(".eh_frame")
    pc, = [r["r_offset"] for r, n in cert.relocations(obj, sec)
           if n == ".text."+name and r["r_info_type"] == 2 and r["r_addend"] == 0]
    data = sec.data()

    def record(i):
        return data[i:i+4+struct.unpack_from("<I", data, i)[0]]

    return record(pc-4-struct.unpack_from("<I", data, pc-4)[0]), record(pc-8), b""


def extract(folder, sites):
    (obj, name, sec), = function(folder)
    core = load(next(folder.glob("probe.core-*.o")))
    external = {s.name: s for s in core.get_section_by_name(".symtab").iter_symbols()
                if s.name.startswith("anon.") and isinstance(s["st_shndx"], int)}
    body = sec.data()
    table = obj.get_section_by_name(".rodata."+name)
    branches = bytearray(TAGS*4)
    check(table.data() == branches, "object table")
    for i, (rel, dst) in zip(range(0, 4*TAGS, 4), cert.relocations(obj, table), strict=True):
        check(rel["r_offset"] == i and rel["r_info_type"] == 2 and dst == sec.name, dst)
        struct.pack_into("<i", branches, i, VA+rel["r_addend"]-TABLE-i)
    rows, literals, tables, calls = [], {}, {}, {}
    tab = obj.get_section_by_name(".symtab")
    for (i, dest), (r, label) in zip(sites, cert.relocations(obj, sec), strict=True):
        check(r["r_offset"] == i and r["r_addend"] == -4 and body[i:i+4] == bytes(4), i)
        kind = r["r_info_type"]
        rows.append(dict(offset=i, width=4, type=kind, addend=-4, symbol=label, endpoint=hex(dest)))
        if dest in GOT:
            check(kind == 9 and GOT[dest][1] in label, label)
        elif 0x1400000 <= dest < 0x6400000:
            check(kind == 4 and "Debug" in label, label)
            symbol = label.removeprefix(".text.")
            check(calls.setdefault(dest, symbol) == symbol, label)
        elif dest == TABLE:
            check(i == 0x19 and kind == 2 and label == table.name, label)
        else:
            check(kind == 2, label)
            sym = tab.get_symbol(r["r_info_sym"])
            owner = obj
            if sym["st_shndx"] == "SHN_UNDEF":
                owner, sym = core, external[label]
            data = owner.get_section(sym["st_shndx"])
            start = sym["st_value"]
            size = sym["st_size"] or data["sh_size"]
            raw = data.data()[start:start+size]
            check(size == len(raw) > 0, label)
            if dest < 0x1400000:
                check(data.name.startswith(".rodata"), label)
                literals[i] = raw
            else:
                check(data.name.startswith(".data.rel.ro") and not start and
                      size == (48 if dest == PAD else 32), label)
                slots = {}
                for entry, symbol in cert.relocations(owner, data):
                    p = entry["r_offset"]
                    check(entry["r_info_type"] == 1 and entry["r_addend"] == 0
                          and raw[p:p+8] == bytes(8), symbol)
                    slots[p] = symbol.removeprefix(".text.")
                check(tables.setdefault(dest, (raw, slots)) == (raw, slots), label)
    return name, body, rows, bytes(branches), literals, tables, calls, simple_frame(obj, name)


def names(md, read, base, end, table):
    """Name literal addressed by the first RIP-relative LEA after each table entry."""
    ins = {x.address: x for x in md.disasm(read(base, end-base), base)}
    check(sum(x.size for x in ins.values()) == end-base, hex(base))
    out = []
    for tag, (d,) in enumerate(struct.iter_unpack("<i", read(table, 4*TAGS))):
        pc = entry = table+d
        check(entry in ins, (hex(base), tag))
        while True:
            x = ins[pc]
            if x.mnemonic == "lea" and "rip" in x.op_str:
                dest = pc+x.size+x.disp
                break
            pc += x.size
            check(pc-entry < 64, (hex(base), tag))
        out.append((entry, pc, dest))
    return out


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(cert.sha(data) == SHA, "digest")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))
    idx = {r["start"]: r for r in cert.fde_extents.eh_frame_records(data)[1]}
    relative = {p: a for p, info, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
                if info == 8}
    text = elf.get_section_by_name(".text")

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    check(text["sh_addr"] <= VA < END == idx[VA]["end"] <= text["sh_addr"]+text["sh_size"], "FDE")
    target = read(VA, END-VA)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    instructions = {i.address: i for i in md.disasm(target, VA)}
    check(sum(x.size for x in instructions.values()) == len(target), "decode")
    fields = {a-VA+x.size-4 for a, x in instructions.items()
              if (x.disp_size == 4 and any(op.type == capstone.x86.X86_OP_MEM and
                  op.mem.base == capstone.x86.X86_REG_RIP for op in x.operands))
              or (x.mnemonic == "call" and x.imm_size == 4)}
    sites = [tuple(int(x, 16) for x in line.split()) for line in
             (HERE/"sites.tsv").read_text().splitlines()[1:]]
    check(len(sites) == 150 and sorted(fields) == [p for p, _ in sites], "operands")
    for p, dest in sites:
        check(cert.destination(target, VA, p) == dest, hex(p))
    first = extract(folder/"first", sites)
    check(first == extract(folder/"second", sites), "reproducibility")
    name, body, rows, branches, literals, tables, calls, frame = first
    print("symbol", name)
    check(len(body) == len(target), "length")
    placed = bytearray(body)
    for p, dest in sites:
        struct.pack_into("<i", placed, p, dest-VA-p-4)
        if p in literals:
            value = literals[p]
            check(read(dest, len(value)) == value, (p, value))
            print("literal", hex(p), hex(dest), value)
    stats = cert.byte_progress.compare(body, target, rows)
    print(hex(VA), len(rows), cert.sha(body), cert.sha(target), {k: v for k, v in stats.items() if not isinstance(v, list)})
    check(placed == target and stats["relocation_qualified"], "placement")
    check(branches == read(TABLE, 4*TAGS), "jump table")
    # The 46 arms name the same variants, in the same tag order, as the
    # registered plain Debug method 0x2e30d40 and its table 0x6162e4.
    ours = names(md, read, VA, END, TABLE)
    theirs = names(md, read, PLAIN, PLAIN_END, PLAIN_TABLE)
    check(PLAIN_END == idx[PLAIN]["end"], "plain FDE")
    tags = []
    for tag, ((entry, pc, dest), (_, _, other)) in enumerate(zip(ours, theirs, strict=True)):
        label = literals[pc+3-VA].decode()
        check(read(other, len(label)) == label.encode(), (tag, label))
        tags.append(label)
        print("tag", tag, hex(entry), hex(pc), hex(dest), hex(other), label)
    check(len(set(tags)) == TAGS, "tag labels")
    for dest, (raw, slots) in sorted(tables.items()):
        check(raw == read(dest, len(raw)), hex(dest))
        check({i for i in range(0, len(raw), 8) if dest+i in relative} == set(slots), hex(dest))
        print("vtable", hex(dest), raw.hex())
        for p, symbol in slots.items():
            fn = relative[dest+p]
            check(fn in idx and calls.setdefault(fn, symbol) == symbol, (hex(fn), symbol))
            print("slot", hex(p), hex(fn), symbol)
    for slot, (fn, _) in GOT.items():
        check(relative[slot] == fn and fn in idx, hex(slot))
        symbols = {r["symbol"] for r in rows if r["endpoint"] == hex(slot)}
        calls[fn], = symbols
        print("GOT", hex(slot), hex(fn))
    for dest, symbol in sorted(calls.items()):
        check(dest in idx, hex(dest))
        print("callee", hex(dest), idx[dest]["end"]-dest, symbol)
    # Direct callers: both NodeError Debug copies (node-runtime) call VA.
    for pc, fn in CALLERS.items():
        check(read(pc, 1) == b"\xe8" and cert.destination(read(pc, 5), pc, 1) == VA, hex(pc))
        check(idx[fn]["start"] == fn and fn < pc < idx[fn]["end"], hex(pc))
        print("caller", hex(pc), hex(fn), read(pc-8, 13).hex())
    tx = numpy.frombuffer(text.data(), dtype=numpy.uint8)
    at = numpy.flatnonzero(tx[:-4] == 0xe8)
    rel = tx[at+1].astype(numpy.int64) | tx[at+2].astype(numpy.int64) << 8 | \
        tx[at+3].astype(numpy.int64) << 16 | tx[at+4].astype(numpy.int64) << 24
    rel = numpy.where(rel >= 1 << 31, rel - (1 << 32), rel)
    found = sorted(int(text["sh_addr"]+i) for i in at[text["sh_addr"]+at+5+rel == VA])
    check(found == sorted(CALLERS), [hex(x) for x in found])
    check(not any(a == VA for a in relative.values()), "no relative slot")
    cert.verify_frame(VA, frame, read, idx[VA])
    check(placed != target[:-1] and placed != target+b"\xcc", "boundaries")
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        check(placed != bad, i)
    (_, _, sec), = function(folder/"text")
    text_body = sec.data()
    check(len(text_body) == 3982, "Text RPC payloads")
    both = function(folder/"both")
    check(not both, "plain method referenced: reference instance stays outlined")
    print("controls text", len(text_body), cert.sha(text_body), "both", len(both))
    record = dict(start=VA, end=END, fde=idx[VA], symbol=name, source_offset=0,
                  source_body_sha256=cert.sha(body), target_body_sha256=cert.sha(target),
                  comparison=stats, relocations=rows, jump_table_hex=branches.hex())
    report = dict(target_sha256=SHA, records=[record])
    for file, raw in [("bodies.bin", body), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/file).write_bytes(raw)
        check((HERE/file).read_bytes() == raw, file)
    print("PASS", len(target), "mutations", len(literals), "literal uses", len(tables), "vtables",
          len(calls), "callees")


if __name__ == "__main__":
    spec = importlib.util.spec_from_file_location(
        "cert", ROOT/"research/work-items/RE-008-node115-listener-certificates/compare.py")
    cert = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cert)
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
