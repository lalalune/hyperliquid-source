"""RE-001 #3906. Verify the outer Clearinghouse JSON VecVisitor from the repository root."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
spec = importlib.util.spec_from_file_location(
    "pair", HERE.parent / "RE-001-unvalidated-pairs-3b7cc20/census.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
sha = pair.sha
WINDOW_PREFIX = "node115-clearinghouse-vec-38b1700-"
START, END, TWIN = 0x38b1700, 0x38b1930, 0x267d5e0
PARENT, SITE = 0x3fcf3f0, 0x3fcf4b2
pair.nested.MATCHES = {START: (560, 68)}
DROP = (4, "drop_in_place", 0x3d93110)
FREE = (9, "_rjem_sdallocx", 0x64df4a0)
PANIC = (9, "panic_in_cleanup", 0x64df4c0)
RESUME = (4, "_Unwind_Resume", 0x63f0a50)
ROLES = [(9, "memcpy", 0x64df508), (4, "has_next_element", 0x3f4cb30),
         (2, "anon.", 0x7d2512), (2, "anon.", 0x648bc10),
         (4, "deserialize_struct", 0x407a530), (9, "grow_one", 0x64e6118),
         DROP, FREE, (4, "drop_in_place", 0x38fb820), PANIC, DROP, FREE,
         RESUME, PANIC, (4, "drop_in_place", 0x38fecb0), RESUME, PANIC]
GOT = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64e6118: 0x43bd1d0}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def objects(folder):
    units = {}
    for path in sorted(folder.glob("driver.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if not (obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL"):
            raise AssertionError()
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym["st_size"] or not sym.name:
                continue
            if sym["st_info"]["type"] == "STT_FUNC" or sym.name.startswith("anon."):
                if not (sym.name not in units):
                    raise AssertionError()
                sec = obj.get_section(sym["st_shndx"])
                units[sym.name] = obj, sym, sec
    return units


def visitor(units):
    (obj, sym, sec), = [v for k, v in units.items() if all(s in k for s in
                         ("VecVisitor", "Clearinghouse", "visit_seq", "StrRead"))]
    if not (sec.name == ".text." + sym.name and sec["sh_flags"] & 4):
        raise AssertionError()
    if not (sym["st_value"] == 0 and sym["st_size"] == sec.data_size == END - START):
        raise AssertionError()
    return obj, sym, sec


def strings(units, names, read, dyn):
    _, name, raw = units[names[2]]
    if not (name["st_value"] == 0 and raw.data() == read(0x7d2512, 13) == b"Clearinghouse"):
        raise AssertionError()
    obj, sym, table = units[names[3]]
    if not (not sym["st_value"] and sym["st_size"] == table.data_size == 304):
        raise AssertionError()
    fields = []
    for offset, (r, ref) in zip(range(0, 304, 16), pair.refs(obj, table), strict=True):
        if not (r["r_info_type"] == 1 and r["r_offset"] == offset):
            raise AssertionError()
        pos = ref["st_value"] + r["r_addend"]
        addr = 0x648bc10 + offset
        kind, va = dyn[addr]
        size, = struct.unpack_from("<Q", table.data(), offset+8)
        if not (kind == 8 and 0 < size < 64 and read(addr+8, 8) == struct.pack("<Q", size)):
            raise AssertionError()
        value = obj.get_section(ref["st_shndx"]).data()[pos:pos+size]
        if not (value == read(va, size)):
            raise AssertionError()
        fields.append(dict(name=value.decode(), slot=addr, va=va, length=size))
    return fields


def compare_helper(obj, body, addr, target):
    roles = {
        0x38fecb0: [DROP, FREE, DROP, FREE, RESUME, PANIC],
        0x3f4cb30: [(4, "peek_error", 0x3ef1a90), (2, "anon.", 0x647dd08),
                    (9, "add_overflow", 0x64df520)],
    }
    code = body.data()
    fields, names, dests = [], [], []
    for (r, ref), (kind, role, dest) in zip(pair.refs(obj, body), roles[addr], strict=True):
        if not (role in ref.name and (r["r_info_type"], r["r_addend"]) == (kind, -4)):
            raise AssertionError()
        fields.append(dict(offset=r["r_offset"], width=4, kind=kind, addend=-4))
        names.append(ref.name)
        dests.append(dest)
    if not (pair.place(addr, code, fields, dests) == target):
        raise AssertionError()
    return dict(raw_source=code.hex(), raw_target=target.hex(), relocations=fields, symbols=names,
                destinations=dests, raw_equal=sum(x == y for x, y in zip(code, target)),
                outside=len(code)-4*len(fields))


def inspect(folder, frames, read, dyn):
    units = objects(folder/"tree")
    obj, sym, sec = visitor(units)
    code = sec.data()
    target = read(START, END-START)
    ops = list(md.disasm(target, START))
    if not (sum(i.size for i in ops) == len(target)):
        raise AssertionError()
    ends = {i.address+i.size-START-4: i for i in ops}
    fields, names, dests, helpers = [], [], [], {}
    for (r, ref), (kind, role, dest) in zip(pair.refs(obj, sec), ROLES, strict=True):
        off = r["r_offset"]
        if not ((r["r_info_type"], r["r_addend"]) == (kind, -4) and role in ref.name):
            raise AssertionError()
        ins = ends[off]
        if kind == 4:
            if not (ins.mnemonic == "call" and ins.imm_size == 4):
                raise AssertionError()
            if role != "_Unwind_Resume":
                unit, other, body = units[ref.name]
                if not (not other["st_value"] and other["st_size"] == body.data_size):
                    raise AssertionError()
                t = read(dest, frames[dest]["end"]-dest)
                helpers[dest] = dict(lengths=[body.data_size, len(t)], hashes=[sha(body.data()), sha(t)])
                if dest in (0x38fecb0, 0x3f4cb30):
                    helpers[dest].update(compare_helper(unit, body, dest, t))
        else:
            if not (ins.disp_size == 4 and ins.operands[-1].mem.base == capstone.x86.X86_REG_RIP):
                raise AssertionError()
            if not (ins.mnemonic == ("lea" if kind == 2 else "mov" if role == "memcpy" else "call")):
                raise AssertionError()
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4))
        names.append(ref.name)
        dests.append(dest)
    if not (names[6] == names[10] and names[6] != names[8]):
        raise AssertionError()
    if not (all("Clearinghouse" in names[k] for k in [4, 5, 6, 8, 14])):
        raise AssertionError()
    if not ("3Vec" in names[14] and "StrRead" in names[4]):
        raise AssertionError()
    if not ([hex(i.address) for i in ops if i.mnemonic == "call" and i.op_str == "r15"] == [
        "0x38b1774", "0x38b17f1"]):
        raise AssertionError()
    placed = pair.place(START, code, fields, dests)
    if not (placed == target):
        raise AssertionError()
    for bad in (read(START-1, 560), read(START+1, 560), target[:-1], target+b"\0"):
        if not (placed != bad):
            raise AssertionError()
    for k in range(len(target)):
        bad = bytearray(target)
        bad[k] ^= 1
        if not (bad != placed):
            raise AssertionError()
    mask = {n for f in fields for n in range(f["offset"], f["offset"]+4)}
    if not (len(mask) == 68):
        raise AssertionError()
    if not (frames[TWIN]["end"] == TWIN+560):
        raise AssertionError()
    twin = read(TWIN, 560)
    if not (all(x == y for k, (x, y) in enumerate(zip(code, twin)) if k not in mask)):
        raise AssertionError()
    alt = [pair.nested.rel(twin, f["offset"], TWIN)+4 for f in fields]
    if not (alt[4] == 0x1f5e410 and pair.place(TWIN, code, fields, dests) != twin):
        raise AssertionError()

    cobj, _, csec = visitor(objects(folder/"control"))
    ctrl = csec.data()
    excluded = {j for r, _ in pair.refs(cobj, csec) for j in range(r["r_offset"], r["r_offset"]+4)}
    diff = [i for i in range(560) if i not in excluded and ctrl[i] != target[i]]
    if not (len(excluded) == 64 and diff == list(range(455, 464))):
        raise AssertionError()
    print("Vec control", sha(ctrl), "non-field differences", diff)
    print("visitor", hex(START), "raw", sum(x == y for x, y in zip(target, code)), "/560",
          "outside", 560-len(mask), "fields", len(fields))
    print("helper lengths (object, target)", [(hex(k), v["lengths"]) for k, v in helpers.items()])
    return code, dict(start=START, end=END, frame=frames[START], symbol=sym.name,
                      source_body_sha256=sha(code), target_body_sha256=sha(target), raw_target=target.hex(),
                      raw_equal=sum(x == y for x, y in zip(target, code)), outside=560-len(mask),
                      relocations=fields, symbols=names, destinations=dests, helpers=helpers,
                      fields=strings(units, names, read, dyn), unwind=pair.nested.unwind(obj, sym, frames[START], read),
                      control=dict(body=ctrl.hex(), differences=diff, excluded=sorted(excluded)),
                      twin=dict(frame=frames[TWIN], destinations=alt, sha256=sha(twin)))


def build_delta(records, bodies_sha, census_sha):
    row, = records
    src, doc = str(HERE/"bodies.bin"), str(HERE/"census.json")
    w = dict(id=WINDOW_PREFIX+"json", target="node115", component="foundation",
             dependency="vendored-crates",
             label="serde_core 1.0.229 VecVisitor<Clearinghouse> over serde_json StrRead (layout model)",
             start=START, end=END, target_body_sha256=row["target_body_sha256"],
             source=dict(path=src, encoding="binary", offset=0, length=560, body_sha256=row["source_body_sha256"]),
             source_kind="Rust 1.95.0 vendored serde_core and serde_json",
             boundary_basis="Complete .text FDE and STT_FUNC. Caller, 19 field names, CFI and LSDA checked.",
             evidence=doc, relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={src: bodies_sha, doc: census_sha})


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    sys.path.insert(0, "tools")
    from fde_extents import eh_frame_records
    left, right = map(Path, sys.argv[1:3])
    if not (not left.samefile(right) and sys.argv[3:] in ([], ["--write"])):
        raise AssertionError()
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (sha(image) == pair.SHA):
        raise AssertionError()
    print(pair.SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    elf = ELFFile(io.BytesIO(image))
    frames = {r["start"]: r for r in eh_frame_records(image)[1]}
    text = elf.get_section_by_name(".text")
    if not (text["sh_addr"] <= START < END <= text["sh_addr"] + text.data_size):
        raise AssertionError()
    if not (frames[START]["end"] == END and frames[PARENT]["end"] == 0x3fcf6b7):
        raise AssertionError()

    def read(addr, size):
        off, = elf.address_offsets(addr, size)
        return image[off:off+size]

    call, = [i for i in md.disasm(read(PARENT, frames[PARENT]["end"]-PARENT), PARENT) if i.address == SITE]
    if not (call.mnemonic == "call" and call.op_str == hex(START)):
        raise AssertionError()
    print(hex(SITE), call.bytes.hex(), "calls", hex(START))
    dyn = {d: (i, v) for d, i, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}
    for slot, dest in GOT.items():
        if not (dyn[slot] == (8, dest)):
            raise AssertionError()
    info, addend = dyn[0x64df508]
    if not (info & 0xffffffff == 6 and addend == 0):
        raise AssertionError()
    if not (elf.get_section_by_name(".dynsym").get_symbol(info >> 32).name == "memcpy"):
        raise AssertionError()
    code, row = inspect(left, frames, read, dyn)
    if not ((code, row) == inspect(right, frames, read, dyn)):
        raise AssertionError()
    print("two builds agree, shifts, length changes, 560 bit flips and twin rejected")
    row.update(source_offset=0, caller=frames[PARENT], site=SITE, call=call.bytes.hex(), got=GOT)
    doc = dict(target_sha256=pair.SHA, records=[row])
    for filename, data in [("bodies.bin", code), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[3:]:
            (HERE/filename).write_bytes(data)
        if not ((HERE/filename).read_bytes() == data):
            raise AssertionError()
        print(filename, sha(data))


if __name__ == "__main__":
    main()
