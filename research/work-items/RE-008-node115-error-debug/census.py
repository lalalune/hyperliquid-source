"""RE-008 #3926. Place debug dispatch, data and field descriptions for node #115."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-re008-error-debug-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, END, TABLE = 0x2e30d40, 0x2e31cbf, 0x6162e4
GOT = {0x64dfad0: (0x167d950, "DebugStruct5field"), 0x64df700: (0x1689750, "5Debug3fmt")}
PAD = 0x64078f8


def check(ok, why):
    if not ok:
        raise ValueError(why)


def load(path):
    return ELFFile(io.BytesIO(path.read_bytes()))


def function(folder):
    for path in sorted(folder.glob("probe.probe.*.o")):
        obj = load(path)
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if "ConsensusError" in sym.name and "3fmt17" in sym.name and sym["st_size"]:
                sec = obj.get_section(sym["st_shndx"])
                check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                      and sec["sh_size"] == sym["st_size"] and sec.name == ".text."+sym.name, sym.name)
                return obj, sym.name, sec
    raise ValueError("missing Debug")


def simple_frame(obj, name):
    sec = obj.get_section_by_name(".eh_frame")
    pc, = [r["r_offset"] for r, n in cert.relocations(obj, sec)
           if n == ".text."+name and r["r_info_type"] == 2 and r["r_addend"] == 0]
    data = sec.data()

    def record(i):
        return data[i:i+4+struct.unpack_from("<I", data, i)[0]]

    return record(pc-4-struct.unpack_from("<I", data, pc-4)[0]), record(pc-8), b""


def extract(folder, sites):
    obj, name, sec = function(folder)
    core = load(next(folder.glob("probe.core-*.o")))
    external = {s.name: s for s in core.get_section_by_name(".symtab").iter_symbols()
                if s.name.startswith("anon.") and isinstance(s["st_shndx"], int)}
    body = sec.data()
    table = obj.get_section_by_name(".rodata."+name)
    branches = bytearray(46*4)
    check(table.data() == branches, "object table")
    for i, (rel, dst) in zip(range(0, 184, 4), cert.relocations(obj, table), strict=True):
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
            check(kind == 4 and "$RF$T" in label and "Debug" in label, label)
            symbol = label.removeprefix(".text.")
            check(calls.setdefault(dest, symbol) == symbol, label)
        elif dest == TABLE:
            check(i == 0x16 and kind == 2 and label == table.name, label)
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
                expected = [24, 32, 40] if dest == PAD else [0, 24] if dest == 0x6452720 else [24]
                check(sorted(slots) == expected, label)
                check(tables.setdefault(dest, (raw, slots)) == (raw, slots), label)
    return name, body, rows, bytes(branches), literals, tables, calls, simple_frame(obj, name)


def helpers(folder, calls):
    found = {}
    aliases = []
    core = load(next(folder.glob("probe.core-*.o")))
    external = {s.name: s for s in core.get_section_by_name(".symtab").iter_symbols()
                if s.name.startswith("anon.") and isinstance(s["st_shndx"], int)}
    wanted = {s: a for a, s in calls.items()}
    check(len(wanted) == len(calls) == 23, "callee bindings")
    for path in sorted(folder.glob("probe.*.o")):
        obj = load(path)
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_size"] == 421 and "Debug$GT$3fmt" in sym.name and sym.name not in wanted:
                sec = obj.get_section(sym["st_shndx"])
                if not sym["st_value"] and sec["sh_size"] == 421:
                    aliases.append((sym.name, sec.data(), [(r["r_offset"], r["r_info_type"], n)
                                    for r, n in cert.relocations(obj, sec)]))
            if not sym["st_size"] or sym.name not in wanted:
                continue
            a = wanted[sym.name]
            sec = obj.get_section(sym["st_shndx"])
            check(sym["st_info"]["type"] == "STT_FUNC" and not sym["st_value"]
                  and sym["st_size"] == sec["sh_size"] and a not in found, sym.name)
            rels = []
            for r, label in cert.relocations(obj, sec):
                check(r["r_info_type"] in (2, 4, 9) and r["r_addend"] == -4, label)
                literal = None
                if r["r_info_type"] == 2:
                    owner = obj
                    item = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
                    if item["st_shndx"] == "SHN_UNDEF":
                        owner, item = core, external[label]
                    segment = owner.get_section(item["st_shndx"])
                    if segment.name.startswith(".rodata"):
                        start = item["st_value"]
                        literal = segment.data()[start:start+(item["st_size"] or segment["sh_size"])]
                rels.append((r["r_offset"], r["r_info_type"], label, literal))
            found[a] = sec.data(), rels
    check(found.keys() == calls.keys(), "missing helpers")
    return found, aliases


def compare_helpers(folder, calls, read, idx, relative):
    first = helpers(folder/"first", calls)
    check(first == helpers(folder/"second", calls), "helper repeat")
    size, fields = 0, 0
    bodies, aliases = first
    for a, (raw, rels) in sorted(bodies.items()):
        check(a+len(raw) == idx[a]["end"], (hex(a), len(raw), idx[a]))
        target = read(a, len(raw))
        masked = set()
        print("helper", hex(a), len(raw), cert.sha(raw), cert.sha(target))
        for p, kind, symbol, literal in rels:
            dest = cert.destination(target, a, p)
            check(raw[p:p+4] == bytes(4), symbol)
            masked.update(range(p, p+4))
            if literal is not None:
                check(literal and read(dest, len(literal)) == literal, (hex(dest), literal))
            if kind in (4, 9):
                fn = relative[dest] if kind == 9 else dest
                check(fn in idx, symbol)
                if fn in calls and calls[fn] != symbol.removeprefix(".text."):
                    check(fn == 0x24a6610, "unexpected folded reference")
                    alias, = [entry for entry in aliases if entry[0] == symbol]
                    reference, ops = bodies[fn]
                    check(alias[1] == reference and alias[2] == [r[:3] for r in ops], "integer alias")
                    print("alias", hex(fn), symbol, calls[fn])
            print("  operand", hex(p), kind, symbol, hex(dest), literal or "-")
        check(len(masked) == 4*len(rels) and
              all(x == y or i in masked for i, (x, y) in enumerate(zip(raw, target))), hex(a))
        size += len(raw)
        fields += len(rels)
    print("supplemental", len(bodies), size, fields, "fixed", size-4*fields)


def companion(md, idx, read, tags):
    # Independent check against the serializer's own table and name operands.
    base, table = 0x25fbb90, 0x5f0c44
    size = idx[base]["end"]-base
    check(size == 10646, "serializer extent")
    ins = {x.address: x for x in md.disasm(read(base, size), base)}
    check(sum(i.size for i in ins.values()) == size, "serializer decode")
    lea = ins[0x25fbba7]
    check(lea.mnemonic == "lea" and lea.address+lea.size+lea.disp == table and
          ins[0x25fbba4].bytes.hex() == "0fb607" and
          read(0x25fbbae, 9).hex() == "486304814801c8ffe0", "byte dispatch")
    for tag, (d,) in enumerate(struct.iter_unpack("<i", read(table, 4*len(tags)))):
        entry = pc = table+d
        while pc-entry < 300:
            i = ins[pc]
            if i.mnemonic == "lea" and "rip" in i.op_str:
                dest = pc+i.size+i.disp
                expected = tags[tag].encode()
                check(read(dest, len(expected)) == expected, (tag, hex(dest)))
                print("serializer", tag, hex(entry), hex(pc), hex(dest), tags[tag])
                break
            pc += i.size
        else:
            raise ValueError(("missing name", tag))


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
    first = extract(folder/"first", sites)
    check(first == extract(folder/"second", sites), "reproducibility")
    name, body, rows, branches, literals, tables, calls, frame = first
    check(len(body) == len(target), "length")
    placed = bytearray(body)
    for p, dest in sites:
        check(cert.destination(target, VA, p) == dest, hex(p))
        struct.pack_into("<i", placed, p, dest-VA-p-4)
        if p in literals:
            value = literals[p]
            check(read(dest, len(value)) == value, (p, value))
            print("literal", hex(p), hex(dest), value)
    stats = cert.byte_progress.compare(body, target, rows)
    print(hex(VA), len(rows), cert.sha(body), cert.sha(target), {k:v for k,v in stats.items() if not isinstance(v,list)})
    check(placed == target and stats["relocation_qualified"], "placement")
    check(branches == read(TABLE, 184), "jump table")
    tags = []
    for tag, (d,) in enumerate(struct.iter_unpack("<i", branches)):
        entry = TABLE+d
        check(entry in instructions, tag)
        offset = next(p for p, _ in sites if p >= entry-VA)
        label = literals[offset].decode()
        check(offset < entry-VA+48, tag)
        tags.append(label)
        print("tag", tag, hex(entry), hex(offset), label)
    check(len(set(tags)) == 46, "tag labels")
    companion(md, idx, read, tags)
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
    compare_helpers(folder, calls, read, idx, relative)
    for dest, symbol in sorted(calls.items()):
        check(dest in idx, hex(dest))
        print("callee", hex(dest), idx[dest]["end"]-dest, symbol)
    caller, vt, loc = 0x2e1b6b0, 0x6451a60, 0x6451ba0
    check(idx[caller]["end"] == 0x2e1da0e, "caller")
    ins = {i.address: i for i in md.disasm(read(caller, idx[caller]["end"]-caller), caller)}
    for pc, address in [(0x2e1d1c8, vt), (0x2e1d1cf, loc)]:
        code = ins[pc].bytes
        check(ins[pc].mnemonic == "lea" and cert.destination(code, pc, 3) == address, pc)
        print("caller", hex(pc), code.hex(), hex(address))
    check(relative[vt] == 0x2dfa490 and relative[vt+24] == VA and
          read(vt+8, 16) == struct.pack("<QQ", 72, 8), "error vtable")
    check(read(relative[loc], 27) == b"node/src/consensus/state.rs" and
          read(loc+8, 16) == struct.pack("<QII", 27, 123, 106), "state location")
    cert.verify_frame(VA, frame, read, idx[VA])
    check(placed != target[:-1] and placed != target+b"\xcc", "boundaries")
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        check(placed != bad, i)
    plain = function(folder/"plain")[2].data()
    check(len(plain) == 3969, "plain RPC strings")
    swap = extract(folder/"swapped", sites)
    changed = [hex(i) for i in literals if literals[i] != swap[4][i]]
    check(swap[1] == body and swap[3] == branches and changed == ["0x603", "0x7ef"], changed)
    print("plain", len(plain), cert.sha(plain), "swapped literal mismatches", changed)
    record = dict(start=VA, end=END, fde=idx[VA], symbol=name, source_offset=0,
                  source_body_sha256=cert.sha(body), target_body_sha256=cert.sha(target),
                  comparison=stats, relocations=rows, jump_table_hex=branches.hex())
    report = dict(target_sha256=SHA, records=[record])
    for file, raw in [("bodies.bin", body), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/file).write_bytes(raw)
        check((HERE/file).read_bytes() == raw, file)
    print("PASS", len(target), "mutations", len(literals), "literal uses", len(tables), "vtables")
def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base + "/bodies.bin", base + "/census.json"
    r = records[0]
    check((r["start"], r["end"]) == (VA, END), "builder")
    row = dict(id=WINDOW_PREFIX+"2e30d40", component="consensus", target="node115",
               label="Consensus error Debug dispatch (0x2e30d40)",
               start=VA, end=END, target_body_sha256=r["target_body_sha256"],
               source=dict(path=path, encoding="binary", offset=0, length=END-VA,
                           body_sha256=r["source_body_sha256"]),
               source_kind="Rust 1.95.0 ThinLTO derived Debug",
               boundary_basis="Complete #115 .text FDE, state.rs vtable and full Debug STT_FUNC",
               evidence=report, relocations=dict(path=report, pointer=["records",0,"relocations"]))
    return dict(windows=[row], evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    spec = importlib.util.spec_from_file_location(
        "cert", ROOT/"research/work-items/RE-008-node115-listener-certificates/compare.py")
    cert = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cert)
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
