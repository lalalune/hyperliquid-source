"""RE-001 #3906. Test rmp-serde's sequence path for Vec<DelayedAction>."""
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
    "base", HERE.parent / "RE-001-delayed-json-38aeb70/census.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
pair, sha, md = base.pair, base.sha, base.md
WINDOW_PREFIX = "node115-delayed-rmp-38a75c0-"
START, END = 0x38a75c0, 0x38a785d
PARENT, SITE = 0x320c660, 0x320c817
pair.nested.MATCHES = {START: (669, 72)}
DROP, FREE, PANIC, RESUME = base.DROP, base.FREE, base.PANIC, base.RESUME
ROLES = [(9, "_rjem_malloc", 0x64df480), (9, "memcpy", 0x64df508),
         (4, "any_inner", 0x31ed0f0), (9, "grow_one", 0x64e6028), DROP, FREE,
         (9, "handle_error", 0x64df498), (4, "drop_in_place", 0x38f74f0),
         PANIC, DROP, FREE, RESUME, PANIC, (4, "drop_in_place", 0x38fd410), RESUME, PANIC]
GOT = {**base.GOT, 0x64df480: 0x6355830, 0x64df498: 0x141e264}


def element(read, dyn, frames):
    name = b"struct DelayedAction with 6 elements"
    if not (dyn[0x6462a50] == (8, 0x7943fb)):
        raise AssertionError()
    if not (read(0x6462a58, 8) == struct.pack("<Q", len(name)) and read(0x7943fb, len(name)) == name):
        raise AssertionError()
    if not (frames[0x31ed0f0]["end"] == 0x31ef750):
        raise AssertionError()
    sites = []
    for i in md.disasm(read(0x31ed0f0, 0x2660), 0x31ed0f0):
        if i.mnemonic == "lea" and i.operands[1].mem.base == capstone.x86.X86_REG_RIP:
            if i.address+i.size+i.disp == 0x6462a50:
                sites.append(i.address)
    if not (0x31ee4b3 in sites and 0x31eee5e in sites):
        raise AssertionError()
    return dict(description=name.decode(), pointer=0x6462a50, string=0x7943fb, sites=sites)


def twins(frames, read, code, mask, fields, dests):
    rows = []
    for start, reader in [(0x2684690, 0x18edd30), (0x58c9740, 0x4acfff0)]:
        if not (frames[start]["end"] == start+669):
            raise AssertionError()
        twin = read(start, 669)
        if not (all(x == y for k, (x, y) in enumerate(zip(code, twin)) if k not in mask)):
            raise AssertionError()
        alt = [pair.nested.rel(twin, f["offset"], start)+4 for f in fields]
        if not (alt[2] == reader and pair.place(start, code, fields, dests) != twin):
            raise AssertionError()
        rows.append(dict(frame=frames[start], destinations=alt, sha256=sha(twin)))
    return rows


def objects(folder):
    # Multiple local symbols may share a spelling across codegen units.
    units = {}
    for path in sorted(folder.glob("rows.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if not (obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL"):
            raise AssertionError()
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym["st_size"] or not sym.name:
                continue
            if sym["st_info"]["type"] == "STT_FUNC" or sym.name.startswith("anon."):
                sec = obj.get_section(sym["st_shndx"])
                units.setdefault(sym.name, []).append((obj, sym, sec))
    return units


def visitor(units):
    (obj, sym, sec), = [v for k, defs in units.items() for v in defs if all(s in k for s in
                         ("VecVisitor", "DelayedAction", "visit_seq", "9SeqAccess"))]
    if not (sec.name == ".text." + sym.name and sec["sh_flags"] & 4):
        raise AssertionError()
    if not (sym["st_value"] == 0 and sym["st_size"] == sec.data_size == END - START):
        raise AssertionError()
    return obj, sym, sec


def inspect(folder, frames, read, dyn):
    units = objects(folder/"both")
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
                (unit, other, body), = units[ref.name]
                if not (not other["st_value"] and other["st_size"] == body.data_size):
                    raise AssertionError()
                t = read(dest, frames[dest]["end"]-dest)
                helpers[dest] = dict(lengths=[body.data_size, len(t)], hashes=[sha(body.data()), sha(t)])
                if dest == 0x38fd410:
                    helpers[dest].update(base.compare_helper(unit, body, dest, t))
        else:
            if not (ins.disp_size == 4 and ins.operands[-1].mem.base == capstone.x86.X86_REG_RIP):
                raise AssertionError()
            if not (ins.mnemonic == ("lea" if kind == 2 else "mov" if role == "memcpy" else "call")):
                raise AssertionError()
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4))
        names.append(ref.name)
        dests.append(dest)
    if not (names[4] == names[9] and names[4] != names[7]):
        raise AssertionError()
    if not (all("DelayedAction" in names[k] for k in [2, 3, 13])):
        raise AssertionError()
    if not (all("ActionLayout" in names[k] for k in [4, 7, 9])):
        raise AssertionError()
    if not ("3Vec" in names[13] and "ReadRefReader" in names[2]):
        raise AssertionError()
    if not ([i.address for i in ops if i.mnemonic == "call" and i.op_str == "r12"] == [
        0x38a7659, 0x38a76b8, 0x38a76e9]):
        raise AssertionError()
    operands = {i.address: i.op_str for i in ops}
    if not (operands[0x38a75d9] == "ebp, 0xc7c" and (1 << 20)//328 == 0xc7c):
        raise AssertionError()
    if not (operands[0x38a7651] == "rsi, [rsp + 0x188]" and operands[0x38a769c] == "r13, 2"):
        raise AssertionError()
    if not (operands[0x38a7771] == "rdi, 0x10" and operands[0x38a77dd] == "rdi, [rsp + 0x198]"):
        raise AssertionError()
    placed = pair.place(START, code, fields, dests)
    if not (placed == target):
        raise AssertionError()
    swapped = dests.copy()
    swapped[4], swapped[7] = swapped[7], swapped[4]
    if not (pair.place(START, code, fields, swapped) != target):
        raise AssertionError()
    for bad in (read(START-1, 669), read(START+1, 669), target[:-1], target+b"\0"):
        if not (placed != bad):
            raise AssertionError()
    for k in range(len(target)):
        bad = bytearray(target)
        bad[k] ^= 1
        if not (bad != placed):
            raise AssertionError()
    mask = {n for f in fields for n in range(f["offset"], f["offset"]+4)}
    if not (len(mask) == 64):
        raise AssertionError()
    cobj, _, csec = visitor(objects(folder/"control"))
    ctrl = csec.data()
    control_symbols = [ref.name for _, ref in pair.refs(cobj, csec)]
    if not (all("DelayedAction" in control_symbols[k] for k in [4, 7, 9])):
        raise AssertionError()
    excluded = {j for r, _ in pair.refs(cobj, csec) for j in range(r["r_offset"], r["r_offset"]+4)}
    diff = [i for i in range(669) if i not in excluded and ctrl[i] != target[i]]
    if not (excluded == mask and diff == [433, 434, 436, 437, 438, 439, 545]):
        raise AssertionError()
    print("Rows-only control", sha(ctrl), "non-field differences", diff)
    print("visitor", hex(START), "raw", sum(x == y for x, y in zip(target, code)), "/669",
          "outside", 669-len(mask), "fields", len(fields))
    print("helper lengths (object, target)", [(hex(k), v["lengths"]) for k, v in helpers.items()])
    return code, dict(start=START, end=END, frame=frames[START], symbol=sym.name,
                      source_body_sha256=sha(code), target_body_sha256=sha(target), raw_target=target.hex(),
                      raw_equal=sum(x == y for x, y in zip(target, code)), outside=669-len(mask),
                      relocations=fields, symbols=names, destinations=dests, helpers=helpers,
                      element=element(read, dyn, frames), unwind=pair.nested.unwind(obj, sym, frames[START], read),
                      control=dict(body=ctrl.hex(), symbols=control_symbols, differences=diff, excluded=sorted(excluded)),
                      twins=twins(frames, read, code, mask, fields, dests))


def build_delta(records, bodies_sha, census_sha):
    row, = records
    src, doc = str(HERE/"bodies.bin"), str(HERE/"census.json")
    w = dict(id=WINDOW_PREFIX+"seq", target="node115", component="foundation",
             dependency="vendored-crates",
             label="serde_core 1.0.229 VecVisitor<DelayedAction> over rmp-serde SeqAccess (layout model)",
             start=START, end=END, target_body_sha256=row["target_body_sha256"],
             source=dict(path=src, encoding="binary", offset=0, length=669, body_sha256=row["source_body_sha256"]),
             source_kind="Rust 1.95.0 vendored serde_core and rmp-serde",
             boundary_basis="Complete .text FDE and STT_FUNC. Caller, element description, CFI and LSDA checked.",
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
    if not (frames[START]["end"] == END and frames[PARENT]["end"] == 0x320cdce):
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
    print("two builds agree, shifts, length changes, 669 bit flips and both twins rejected")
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
