"""RE-001 #3906. Check shared key and value specializations across four Content readers."""
import importlib.util
import io
import json
from pathlib import Path
import sys

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
spec = importlib.util.spec_from_file_location("negative", HERE / "verify.py")
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)
md, pair = control.md, control.pair
WINDOW_PREFIX = "node115-content-pair-order-"
MISSES = {0x3b52b70: (118, 382), 0x3b52830: (111, 821),
          0x3a9f2e0: (112, 400), 0x3a9bfb0: (112, 666)}


def edges(name):
    scalar = name.startswith("scalar")
    table = 0x646f7d8 if scalar else 0x646f8d8
    release = pair.FREE if scalar else 0x3b5f380
    if name.endswith("json"):
        length, invalid, key = pair.LENGTH, pair.INVALID, 0x3b52b70
        value = 0x3975910 if scalar else 0x3a9f2e0
    else:
        length, invalid, key = 0x2f7fe90, 0x3b67750, 0x3b52830
        value = 0x3977b10 if scalar else 0x3a9bfb0
    return [table, length, pair.DROP, key, pair.FREE, key, table, length,
            pair.FREE, value, pair.DROP, table, invalid, pair.EXPECT, length,
            release, pair.LOC, pair.ADD, release, pair.RESUME, pair.FREE,
            pair.DROP, pair.CLEAN, pair.CONTENT, pair.RESUME, pair.CLEAN]


def data_ref(obj, ref, dest, read, dynamic):
    section = obj.get_section(ref["st_shndx"])
    raw = section.data()
    (rel, symbol), = pair.refs(obj, section)
    if not (rel["r_info_type"] == 1 and not ref["st_value"]):
        raise AssertionError()
    if dest == pair.LOC:
        if not (rel["r_offset"] == 0 and dynamic[dest] == 0x443ca6):
            raise AssertionError()
        if not (read(dynamic[dest], 61).endswith(b"/serde/src/private/de.rs")):
            raise AssertionError()
        if not (raw[16:] == read(dest+16, 8) == bytes.fromhex("2706000015000000")):
            raise AssertionError()
        path = obj.get_section(symbol["st_shndx"]).data()
        off = symbol["st_value"] + rel["r_addend"]
        if not (path[off:off+int.from_bytes(raw[8:16], "little")].endswith(b"/src/private/de.rs")):
            raise AssertionError()
        return dict(location=dest, source=raw.hex(), line=1575, column=21)
    if not (rel["r_offset"] == 24 and not rel["r_addend"] and len(raw) == 32):
        raise AssertionError()
    if not (read(dest, 24) == raw[:24]):
        raise AssertionError()
    slot, role = (0x5c4ef80, "ExpectedInSeq") if dest == pair.EXPECT else (0x38db600, "TupleVisitor")
    if not (dynamic[dest+24] == slot and role in symbol.name):
        raise AssertionError()
    return dict(table=dest, source=raw.hex(), slot=slot, method=symbol.name)


def inspect(folder, name, frames, read, dynamic):
    start, parent, site, *_ = control.cases[name]
    frame = frames[start]
    target = read(start, frame["end"]-start)
    caller = frames[parent]
    call, = [i for i in md.disasm(read(parent, caller["end"]-parent), parent) if i.address == site]
    if not (call.bytes[0] == 232 and call.operands[0].imm == start):
        raise AssertionError()
    units = pair.objects(folder / (name+"-shared"))
    (obj, sym, sec), = [v for n, v in units.items() if "next_element_seed" in n
                        and "SeqDeserializer" in n and "Keyword" in n]
    if not (("serde_json" if name.endswith("json") else "rmp_serde") in sym.name):
        raise AssertionError()
    if not (("6Scalar" in sym.name) == name.startswith("scalar")):
        raise AssertionError()
    src = sec.data()
    if not (len(src) == len(target) and sec["sh_flags"] & 4):
        raise AssertionError()
    ins = list(md.disasm(src, 0))
    if not (sum(i.size for i in ins) == len(src)):
        raise AssertionError()
    ends = {i.address+i.size: i for i in ins}
    fields, symbols, data, helpers = [], [], {}, {}
    targets = edges(name)
    for (r, ref), dest in zip(pair.refs(obj, sec), targets, strict=True):
        off, kind = r["r_offset"], r["r_info_type"]
        if not (kind in (2, 4, 9) and r["r_addend"] == -4):
            raise AssertionError()
        if not (pair.nested.rel(target, off, start)+4 == dest):
            raise AssertionError()
        i = ends[off+4]
        symbol = ref.name or obj.get_section(ref["st_shndx"]).name
        if kind == 4:
            if not (i.mnemonic == "call" and i.imm_size == 4):
                raise AssertionError()
            if dest == pair.RESUME:
                if not (symbol == "_Unwind_Resume"):
                    raise AssertionError()
            else:
                if dest not in helpers:
                    h = control.helper_comparison(units, symbol, dest, frames, read)
                    if dest in MISSES:
                        if not ((h["source_length"], h["target_length"]) == MISSES[dest]):
                            raise AssertionError()
                    else:
                        if not (not h["mismatches"]):
                            raise AssertionError()
                    helpers[dest] = h
                if not (helpers[dest]["symbol"] == symbol):
                    raise AssertionError()
        else:
            if not (i.disp_size == 4 and any(
                op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in i.operands)):
                raise AssertionError()
            if kind == 9:
                expected, role = pair.SLOTS[dest]
                if not (dynamic[dest] == expected and role in symbol):
                    raise AssertionError()
                data[dest] = dict(slot=dest, target=expected, role=role)
            else:
                data[dest] = data_ref(obj, ref, dest, read, dynamic)
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4))
        symbols.append(symbol)
    if not (symbols[3] == symbols[5] and "visit_newtype_struct" in symbols[3]):
        raise AssertionError()
    if not (("deserialize_enum" if name.startswith("scalar") else "deserialize_newtype_struct") in symbols[9]):
        raise AssertionError()
    placed = pair.place(start, src, fields, targets)
    if not (placed == target):
        raise AssertionError()
    for bad in (target[:-1], target+b"\0", read(start-1, len(src)), read(start+1, len(src))):
        if not (placed != bad):
            raise AssertionError()
    mask = {k for f in fields for k in range(f["offset"], f["offset"]+4)}
    if not (len(mask) == 104):
        raise AssertionError()
    bad = bytearray(target)
    for k in range(len(src)):
        bad[k] ^= 1
        if not (bad != placed):
            raise AssertionError()
        bad[k] ^= 1
    for j in range(len(fields)):
        changed = targets.copy()
        changed[j] += 1
        if not (pair.place(start, src, fields, changed) != target):
            raise AssertionError()
    row = dict(name=name, start=start, end=frame["end"], frame=frame,
               caller=caller, site=site, call=call.bytes.hex(), symbol=sym.name,
               source_body_sha256=pair.sha(src), target_body_sha256=pair.sha(target),
               target=target.hex(), raw_equal=sum(x == y for x, y in zip(src, target)),
               outside_fields=len(src)-len(mask), relocations=fields, symbols=symbols,
               destinations=targets, helpers=helpers, data=data,
               unwind=pair.nested.unwind(obj, sym, frame, read))
    return src, row


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    windows = []
    for i, r in enumerate(records):
        a, end = r['start'], r['end']
        row = dict(id=WINDOW_PREFIX + format(a, 'x'), target='node115', component='foundation',
                   dependency='vendored-crates', label='serde SeqDeserializer::next_element_seed, nested string key pair '+r['name'],
                   start=a, end=end, target_body_sha256=r['target_body_sha256'],
                   source=dict(path=blob, encoding='binary', offset=r['source_offset'],
                               length=end-a, body_sha256=r['source_body_sha256']),
                   source_kind='serde 1.0.229 compiled with rustc 1.95.0',
                   boundary_basis='Complete node #115 .text FDE and rustc 1.95.0 FUNC section. Caller, CFI and relocation checks in census.py.',
                   evidence=doc)
        row['relocations'] = dict(path=doc, pointer=['records', i, 'relocations'])
        windows.append(row)
    return dict(windows=windows, evidence_sha256={blob: bodies_sha, doc: census_sha})


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (pair.sha(image) == pair.SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name(".text")
    frames = {f["start"]: f for f in control.eh_frame_records(image)[1]}
    dynamic = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8 and not r["r_info_sym"]}

    def read(addr, size):
        off, = elf.address_offsets(addr, size)
        return image[off:off+size]

    one, two = map(Path, sys.argv[1:3])
    if not (one.resolve() != two.resolve()):
        raise AssertionError()
    print("node #115", pair.SHA, sys.version.split()[0], cs.__version__, pair.elftools.__version__)
    rows, blob = [], b""
    for name in control.cases:
        src, row = inspect(one, name, frames, read, dynamic)
        if not ((src, row) == inspect(two, name, frames, read, dynamic)):
            raise AssertionError()
        if not (text["sh_addr"] <= row["start"] < row["end"] <= text["sh_addr"]+text.data_size):
            raise AssertionError()
        print(name, hex(row["start"]), len(src), row["raw_equal"], row["outside_fields"])
        row["source_offset"] = len(blob)
        blob += src
        rows.append(row)
    doc = json.dumps(dict(target_sha256=pair.SHA, records=rows), indent=2).encode()+b"\n"
    for file, raw in [("bodies.bin", blob), ("census.json", doc)]:
        if sys.argv[3:] == ["--write"]:
            (HERE/file).write_bytes(raw)
        if not ((HERE/file).read_bytes() == raw):
            raise AssertionError()
        print(file, pair.sha(raw))


if __name__ == "__main__":
    main()
