"""RE-001 #3906. Verify the outer DelayedAction JSON VecVisitor from the repository root."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
spec = importlib.util.spec_from_file_location(
    "pair", HERE.parent / "RE-001-unvalidated-pairs-3b7cc20/census.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
sha = pair.sha
WINDOW_PREFIX = "node115-delayed-json-38aeb70-"
START, END, TWIN = 0x38aeb70, 0x38aeda0, 0x2675fd0
PARENT, SITE = 0x3fbe210, 0x3fbe2d2
pair.nested.MATCHES = {START: (560, 68)}
DROP = (4, "drop_in_place", 0x3d8e910)
FREE = (9, "_rjem_sdallocx", 0x64df4a0)
PANIC = (9, "panic_in_cleanup", 0x64df4c0)
RESUME = (4, "_Unwind_Resume", 0x63f0a50)
ROLES = [(9, "memcpy", 0x64df508), (4, "has_next_element", 0x3f4cb30),
         (2, "anon.", 0x7badf5), (2, "anon.", 0x64765e8),
         (4, "deserialize_struct", 0x3fd7b40), (9, "grow_one", 0x64e6028),
         DROP, FREE, (4, "drop_in_place", 0x38f74f0), PANIC, DROP, FREE,
         RESUME, PANIC, (4, "drop_in_place", 0x38fd410), RESUME, PANIC]
GOT = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64e6028: 0x43bbf70}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def objects(folder):
    # Multiple local symbols may share a spelling across codegen units.
    units = {}
    for path in sorted(folder.glob("driver.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        assert obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL"
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym["st_size"] or not sym.name:
                continue
            if sym["st_info"]["type"] == "STT_FUNC" or sym.name.startswith("anon."):
                sec = obj.get_section(sym["st_shndx"])
                units.setdefault(sym.name, []).append((obj, sym, sec))
    return units


def visitor(units):
    (obj, sym, sec), = [v for k, defs in units.items() for v in defs if all(s in k for s in
                         ("VecVisitor", "DelayedAction", "visit_seq", "StrRead"))]
    assert sec.name == ".text." + sym.name and sec["sh_flags"] & 4
    assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size == END - START
    return obj, sym, sec


def strings(units, names, read, dyn):
    (_, name, raw), = units[names[2]]
    assert name["st_value"] == 0 and raw.data() == read(0x7badf5, 13) == b"DelayedAction"
    (obj, sym, table), = units[names[3]]
    assert not sym["st_value"] and sym["st_size"] == table.data_size == 96
    fields = []
    for offset, (r, ref) in zip(range(0, 96, 16), pair.refs(obj, table), strict=True):
        assert r["r_info_type"] == 1 and r["r_offset"] == offset
        pos = ref["st_value"] + r["r_addend"]
        addr = 0x64765e8 + offset
        kind, va = dyn[addr]
        size, = struct.unpack_from("<Q", table.data(), offset+8)
        assert kind == 8 and 0 < size < 64 and read(addr+8, 8) == struct.pack("<Q", size)
        value = obj.get_section(ref["st_shndx"]).data()[pos:pos+size]
        assert value == read(va, size)
        fields.append(dict(name=value.decode(), slot=addr, va=va, length=size))
    assert [f["name"] for f in fields] == [
        "user", "action", "id", "is_frontend", "expires_after", "broadcaster"]
    return fields


def compare_helper(obj, body, addr, target):
    roles = {
        0x38fd410: [DROP, FREE, DROP, FREE, RESUME, PANIC],
        0x3f4cb30: [(4, "peek_error", 0x3ef1a90), (2, "anon.", 0x647dd08),
                    (9, "add_overflow", 0x64df520)],
    }
    code = body.data()
    fields, names, dests = [], [], []
    for (r, ref), (kind, role, dest) in zip(pair.refs(obj, body), roles[addr], strict=True):
        assert role in ref.name and (r["r_info_type"], r["r_addend"]) == (kind, -4)
        fields.append(dict(offset=r["r_offset"], width=4, kind=kind, addend=-4))
        names.append(ref.name)
        dests.append(dest)
    assert pair.place(addr, code, fields, dests) == target
    return dict(raw_source=code.hex(), raw_target=target.hex(), relocations=fields, symbols=names,
                destinations=dests, raw_equal=sum(x == y for x, y in zip(code, target)),
                outside=len(code)-4*len(fields))


def inspect(folder, frames, read, dyn):
    units = objects(folder/"both")
    obj, sym, sec = visitor(units)
    code = sec.data()
    target = read(START, END-START)
    ops = list(md.disasm(target, START))
    assert sum(i.size for i in ops) == len(target)
    ends = {i.address+i.size-START-4: i for i in ops}
    fields, names, dests, helpers = [], [], [], {}
    for (r, ref), (kind, role, dest) in zip(pair.refs(obj, sec), ROLES, strict=True):
        off = r["r_offset"]
        assert (r["r_info_type"], r["r_addend"]) == (kind, -4) and role in ref.name
        ins = ends[off]
        if kind == 4:
            assert ins.mnemonic == "call" and ins.imm_size == 4
            if role != "_Unwind_Resume":
                (unit, other, body), = units[ref.name]
                assert not other["st_value"] and other["st_size"] == body.data_size
                t = read(dest, frames[dest]["end"]-dest)
                helpers[dest] = dict(lengths=[body.data_size, len(t)], hashes=[sha(body.data()), sha(t)])
                if dest in (0x38fd410, 0x3f4cb30):
                    helpers[dest].update(compare_helper(unit, body, dest, t))
        else:
            assert ins.disp_size == 4 and ins.operands[-1].mem.base == capstone.x86.X86_REG_RIP
            assert ins.mnemonic == ("lea" if kind == 2 else "mov" if role == "memcpy" else "call")
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4))
        names.append(ref.name)
        dests.append(dest)
    assert names[6] == names[10] and names[6] != names[8]
    assert all("DelayedAction" in names[k] for k in [4, 5, 14])
    assert all("ActionLayout" in names[k] for k in [6, 8, 10])
    assert "3Vec" in names[14] and "StrRead" in names[4]
    assert [hex(i.address) for i in ops if i.mnemonic == "call" and i.op_str == "r15"] == [
        "0x38aebe4", "0x38aec58"]
    placed = pair.place(START, code, fields, dests)
    assert placed == target
    swapped = dests.copy()
    swapped[6], swapped[8] = swapped[8], swapped[6]
    assert pair.place(START, code, fields, swapped) != target
    assert [(hex(i.address), i.op_str) for i in ops if i.address in (0x38aec40, 0x38aecb0, 0x38aed28)] == [
        ("0x38aec40", "rbx, 2"), ("0x38aecb0", "rdi, 0x10"), ("0x38aed28", "rdi, [rsp + 0x190]")]
    assert read(0x3d8e910, 39) == read(0x38f74f0, 39)
    for bad in (read(START-1, 560), read(START+1, 560), target[:-1], target+b"\0"):
        assert placed != bad
    for k in range(len(target)):
        bad = bytearray(target)
        bad[k] ^= 1
        assert bad != placed
    mask = {n for f in fields for n in range(f["offset"], f["offset"]+4)}
    assert len(mask) == 68
    assert frames[TWIN]["end"] == TWIN+560
    twin = read(TWIN, 560)
    assert _strict_all(x == y for k, (x, y) in enumerate(zip(code, twin)) if k not in mask)
    alt = [pair.nested.rel(twin, f["offset"], TWIN)+4 for f in fields]
    assert alt[4] == 0x1f5ab90 and pair.place(TWIN, code, fields, dests) != twin

    cobj, _, csec = visitor(objects(folder/"control"))
    ctrl = csec.data()
    control_symbols = [ref.name for _, ref in pair.refs(cobj, csec)]
    assert all("DelayedAction" in control_symbols[k] for k in [6, 8, 10])
    excluded = {j for r, _ in pair.refs(cobj, csec) for j in range(r["r_offset"], r["r_offset"]+4)}
    diff = [i for i in range(560) if i not in excluded and ctrl[i] != target[i]]
    assert excluded == mask and diff == [320, 321, 323, 324, 325, 326, 327, 444]
    print("Rows-only control", sha(ctrl), "non-field differences", diff)
    print("visitor", hex(START), "raw", sum(x == y for x, y in zip(target, code)), "/560",
          "outside", 560-len(mask), "fields", len(fields))
    print("helper lengths (object, target)", [(hex(k), v["lengths"]) for k, v in helpers.items()])
    return code, dict(start=START, end=END, frame=frames[START], symbol=sym.name,
                      source_body_sha256=sha(code), target_body_sha256=sha(target), raw_target=target.hex(),
                      raw_equal=sum(x == y for x, y in zip(target, code)), outside=560-len(mask),
                      relocations=fields, symbols=names, destinations=dests, helpers=helpers,
                      fields=strings(units, names, read, dyn), unwind=pair.nested.unwind(obj, sym, frames[START], read),
                      control=dict(body=ctrl.hex(), symbols=control_symbols, differences=diff, excluded=sorted(excluded)),
                      twin=dict(frame=frames[TWIN], destinations=alt, sha256=sha(twin)))


def build_delta(records, bodies_sha, census_sha):
    row, = records
    src, doc = str(HERE/"bodies.bin"), str(HERE/"census.json")
    w = dict(id=WINDOW_PREFIX+"json", target="node115", component="foundation",
             dependency="vendored-crates",
             label="serde_core 1.0.229 VecVisitor<DelayedAction> over serde_json StrRead (layout model)",
             start=START, end=END, target_body_sha256=row["target_body_sha256"],
             source=dict(path=src, encoding="binary", offset=0, length=560, body_sha256=row["source_body_sha256"]),
             source_kind="Rust 1.95.0 vendored serde_core and serde_json",
             boundary_basis="Complete .text FDE and STT_FUNC. Caller, six field names, CFI and LSDA checked.",
             evidence=doc, relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={src: bodies_sha, doc: census_sha})


def dispatch(frames, read):
    """Compare partitions of action tags by destination, without equating handlers."""
    results = []
    for start, table in [(0x38f74f0, 0x79e718), (0x3d8e910, 0x7bddc4)]:
        size = frames[start]["end"] - start
        code = read(start, size)
        ins = {i.address-start: i for i in md.disasm(code, start)}
        assert (ins[16].mnemonic, ins[16].op_str) == ("sub", "rcx, 0x86")
        assert ins[23].op_str == "eax, 0x14" and ins[28].mnemonic == "cmovae"
        assert ins[32].mnemonic == "dec" and ins[35].op_str == "rax, 0x59"
        assert ins[39].mnemonic == "ja"
        lea = ins[48]
        assert lea.mnemonic == "lea" and lea.address+lea.size+lea.disp == table
        assert ins[55].mnemonic == "movsxd" and ins[55].op_str == "rax, dword ptr [rcx + rax*4]"
        assert ins[59].op_str == "rax, rcx" and ins[62].mnemonic == "jmp" and ins[62].op_str == "rax"
        raw = read(table, 90*4)
        targets = [table+x for x in struct.unpack("<90i", raw)]
        assert _strict_all(x-start in ins for x in targets)
        assert targets[4] == ins[39].operands[0].imm
        index = list(dict.fromkeys(targets))
        assert len(index) == 31
        results.append(dict(start=start, size=size, prefix=code[:64].hex(), table=table,
                            data=raw.hex(), blocks=index, classes=[index.index(x) for x in targets]))
    assert results[0]["classes"] == results[1]["classes"]
    changed = results[0]["classes"].copy()
    changed[30] = changed[1]
    assert changed != results[1]["classes"]
    print("action cleanup dispatch agrees on 90 slots and 31 distinct destinations per table")
    return results


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    sys.path.insert(0, "tools")
    from fde_extents import eh_frame_records
    left, right = map(Path, sys.argv[1:3])
    assert not left.samefile(right) and sys.argv[3:] in ([], ["--write"])
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == pair.SHA
    print(pair.SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    elf = ELFFile(io.BytesIO(image))
    frames = {r["start"]: r for r in eh_frame_records(image)[1]}
    text = elf.get_section_by_name(".text")
    assert text["sh_addr"] <= START < END <= text["sh_addr"] + text.data_size
    assert frames[START]["end"] == END and frames[PARENT]["end"] == 0x3fbe4d7

    def read(addr, size):
        off, = elf.address_offsets(addr, size)
        return image[off:off+size]

    call, = [i for i in md.disasm(read(PARENT, frames[PARENT]["end"]-PARENT), PARENT) if i.address == SITE]
    assert call.mnemonic == "call" and call.op_str == hex(START)
    print(hex(SITE), call.bytes.hex(), "calls", hex(START))
    dyn = {d: (i, v) for d, i, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}
    for slot, dest in GOT.items():
        assert dyn[slot] == (8, dest)
    info, addend = dyn[0x64df508]
    assert info & 0xffffffff == 6 and addend == 0
    assert elf.get_section_by_name(".dynsym").get_symbol(info >> 32).name == "memcpy"
    code, row = inspect(left, frames, read, dyn)
    assert (code, row) == inspect(right, frames, read, dyn)
    print("two builds agree, shifts, length changes, 560 bit flips and twin rejected")
    row.update(dispatch=dispatch(frames, read), source_offset=0, caller=frames[PARENT], site=SITE, call=call.bytes.hex(), got=GOT)
    doc = dict(target_sha256=pair.SHA, records=[row])
    for filename, data in [("bodies.bin", code), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[3:]:
            (HERE/filename).write_bytes(data)
        assert (HERE/filename).read_bytes() == data
        print(filename, sha(data))


if __name__ == "__main__":
    main()
