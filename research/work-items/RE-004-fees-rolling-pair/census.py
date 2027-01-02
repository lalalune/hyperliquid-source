"""RE-004 fees. Validate the complete #115 two-lane daily volume window."""
import csv
import io
import json
from pathlib import Path
import re
import struct
import subprocess as sp
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

START = 0x3674670
SIZE = 969
WINDOW_PREFIX = "node115-fees-rolling-pair-3674670"
DATE = ("NaiveDate8add_days", 9, 0x64e0aa0, 0x16290d0)
HOOK = ("report_overflow_ext", 9, 0x64e4ea8, 0x4524e40)
OVER = ("anon.", 2, 0x6493948, 0x6493948)
QUEUE = ("16binary_search_by", 4, 0x4551c20, 0x4551c20)
MESSAGE = (".rodata.", 2, 0x465a95, 0x465a95)
LOCATION = (".data.rel.ro.", 2, 0x63fc148, 0x63fc148)
PANIC = ("13expect_failed", 9, 0x64df770, 0x1680bd0)
ENDPOINTS = [DATE, OVER, HOOK, OVER, HOOK, DATE, DATE, QUEUE,
             OVER, HOOK, OVER, HOOK, MESSAGE, LOCATION, PANIC]


def build_delta(records, bodies_sha, census_sha):
    row, = records
    assert row["start"] == START and row["end"] == START + SIZE
    base = HERE.relative_to(ROOT).as_posix()
    data = base + "/bodies.bin"
    evidence = base + "/census.json"
    window = dict(id=WINDOW_PREFIX, component="fees", target="node115",
                  label="Two-lane rolling volume window (0x3674670)",
                  start=START, end=START+SIZE, target_body_sha256=row["target_body_sha256"],
                  source=dict(path=data, encoding="binary", offset=0, length=SIZE, body_sha256=row["source_body_sha256"]),
                  source_kind="Rust 1.95.0 first-party fees rebuild",
                  boundary_basis="Complete #115 .eh_frame FDE, matching STT_FUNC and decoded unwind rows",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={data: bodies_sha, evidence: census_sha})


def unwind(elf, offset, length, pc):
    sec = elf.get_section_by_name(".eh_frame")
    info = CallFrameInfo(io.BytesIO(sec.data()), sec.data_size, sec["sh_addr"],
                         elf.get_dwarf_info().structs, for_eh_frame=True)
    fde = info._parse_entry_at(offset)
    assert fde["address_range"] == length and fde.lsda_pointer is None
    base = fde["initial_location"]
    if pc is not None:
        assert base == pc
    rows = []
    for row in fde.get_decoded().table:
        assert row["cfa"].expr is None
        regs = {str(k): [v.type, v.arg] for k, v in row.items() if isinstance(k, int)}
        rows.append([row["pc"]-base, row["cfa"].reg, row["cfa"].offset, regs])
    return rows



def extract(folder):
    base = ROOT / 'work' / folder / 'release' / 'deps'
    objects = [ELFFile(io.BytesIO(path.read_bytes()))
               for path in sorted(base.glob("fees_window_pair.fees_window_pair.*.o"))]
    obj, = [o for o in objects if o.get_section_by_name(".text.rolling_pair")]
    symbols = obj.get_section_by_name(".symtab")
    fn, = symbols.get_symbol_by_name("rolling_pair")
    idx = fn["st_shndx"]
    sec = obj.get_section(idx)
    code = sec.data()
    assert fn["st_info"]["type"] == "STT_FUNC" and obj["e_type"] == "ET_REL"
    assert fn["st_value"] == 0 and fn["st_size"] == len(code)
    if folder == "pair-neg":
        return len(code), digest(code)
    assert len(code) == SIZE
    rel = obj.get_section_by_name(".rela" + sec.name)
    assert rel["sh_info"] == idx
    fields = []
    for r, (name, kind, addr, dest) in zip(rel.iter_relocations(), ENDPOINTS, strict=True):
        off = r["r_offset"]
        sym = symbols.get_symbol(r["r_info_sym"])
        label = sym.name or obj.get_section(sym["st_shndx"]).name
        assert (r["r_info_type"], r["r_addend"]) == (kind, -4)
        assert name in label and code[off:off+4] == bytes(4)
        if addr == MESSAGE[2]:
            assert obj.get_section(sym["st_shndx"]).data() == b"`NaiveDate - TimeDelta` overflowed"
        if addr == LOCATION[2]:
            loc = obj.get_section(sym["st_shndx"]).data()
            assert struct.unpack_from("<II", loc, 16) == (2061, 38)
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=label,
                           operand_va=addr, destination_va=dest))
    fr = obj.get_section_by_name(".rela.eh_frame")
    ref, = [r for r in fr.iter_relocations() if symbols.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
    assert ref["r_info_type"] == 2 and ref["r_addend"] == 0
    return {START: (code, fields, unwind(obj, ref["r_offset"]-8, SIZE, None))}


def placed(source, fields, start):
    out = bytearray(source)
    for row in fields:
        off = row["offset"]
        struct.pack_into("<i", out, off, row["operand_va"] + row["addend"] - start - off)
    return bytes(out)


def main():
    if not __debug__:
        sys.exit("assertions required")
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert digest(image) == SHA
    elf = ELFFile(io.BytesIO(image))
    print("node #115", SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(sp.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    with (ROOT / "work/index/node-115-fde.tsv").open() as file:
        fdes = {int(r["start_va"], 16): r for r in csv.DictReader(file, delimiter="\t")}
    def read(va, size):
        off, = elf.address_offsets(va, size)
        return image[off:off+size]
    def body(va, size):
        r = fdes[va]
        assert r["section"] == ".text" and int(r["end_va"], 16) == va + size
        fva = int(r["fde_va"], 16)
        _, back, delta, n = struct.unpack("<IIiI", read(fva, 16))
        assert fva+8+delta == va and n == size and fva+4-back == int(r["cie_va"], 16)
        return read(va, size)

    first = extract("pair-a")
    assert first == extract("pair-b")
    negative = extract("pair-neg")
    assert negative[0] == 608
    print("default unswitch negative", negative)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for caller, end, sites in [
        (0x2beafb0, 0x2bec9c8, [0x2beb26a, 0x2beb469]),
        (0x54c2af0, 0x54c4508, [0x54c2daa, 0x54c2fa9]),
        (0x54c4510, 0x54c5f28, [0x54c47ca, 0x54c49c9])
    ]:
        data = body(caller, end-caller)
        direct = [i.address for i in md.disasm(data, caller)
                  if i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_IMM
                  and i.operands[0].imm == START]
        assert direct == sites
        print("caller", hex(caller), digest(data), list(map(hex, direct)))
    slots = {addr: dest for _, _, addr, dest in (DATE, HOOK, PANIC)}
    slots.update({OVER[2]: 0x43df4b, LOCATION[2]: 0x44583a})
    rela = elf.get_section_by_name(".rela.dyn")
    assert rela["sh_entsize"] == 24
    found = [(addr, kind, value) for addr, kind, value in struct.iter_unpack("<QQq", rela.data())
             if addr in slots]
    assert sorted(found) == sorted((a, 8, v) for a, v in slots.items())
    for addr, _, value in found:
        print("RELATIVE", hex(addr), hex(value))

    for address, suffix, line, col in [(OVER[2], b"l1/src/qtys/impl_ntl.rs", 682, 1),
                                       (LOCATION[2], b"chrono/src/naive/date/mod.rs", 2061, 38)]:
        _, n, l, c = struct.unpack("<QQII", read(address, 24))
        path = read(slots[address], n)
        assert path.endswith(suffix) and (l, c) == (line, col)
        print("location", hex(address), digest(path), suffix, l, c)
    assert read(MESSAGE[2], 34) == b"`NaiveDate - TimeDelta` overflowed"
    for endpoint, size in [(DATE, 556), (PANIC, 52), (QUEUE, 320), (HOOK, 369)]:
        target = body(endpoint[3], size)
        print("endpoint", hex(endpoint[3]), size, digest(target))
        if endpoint != HOOK:
            for build in ("pair-a", "pair-b"):
                shared = ROOT / "work" / build / "release/libfees_window_pair.so"
                binary = ELFFile(io.BytesIO(shared.read_bytes()))
                sym, = [s for s in binary.get_section_by_name(".symtab").iter_symbols()
                        if endpoint[0] in s.name and s["st_size"] == size]
                binary.stream.seek(next(binary.address_offsets(sym["st_value"], size)))
                local = binary.stream.read(size)
                print(build, digest(local), "raw equal", sum(a == b for a, b in zip(local, target, strict=True)))
    text = elf.get_section_by_name(".text")
    data = text.data()
    bodies = b""
    records = []
    for va, (code, fields, rows) in first.items():
        size = len(code)
        target = body(va, size)
        fva = int(fdes[va]["fde_va"], 16)
        assert rows == unwind(elf, fva-elf.get_section_by_name(".eh_frame")["sh_addr"], size, va)
        print("FDE", hex(va), hex(fva), "rows", len(rows), "two builds", digest(code))
        instructions = list(md.disasm(target, va))
        assert sum(i.size for i in instructions) == size
        calls = []
        for ins in instructions:
            if ins.group(capstone.CS_GRP_JUMP):
                assert ins.operands[0].type == capstone.CS_OP_IMM
                assert ins.operands[0].imm in {i.address for i in instructions}
            if ins.mnemonic == "call" and ins.operands[0].type == capstone.CS_OP_IMM:
                calls.append(ins.address + ins.imm_offset - va)
            if any(op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                   for op in ins.operands):
                calls.append(ins.address + ins.disp_offset - va)
        assert [(i.address, i.op_str) for i in instructions
                if i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_REG] == [(0x36748dc, "r15")]
        assert calls == [r["offset"] for r in fields]
        pattern, cursor = b"", 0
        for field in fields:
            off = field["offset"]
            pattern += re.escape(code[cursor:off]) + b"...."
            cursor = off + 4
            print(hex(va+off), field["kind"], hex(field["operand_va"]),
                  "destination", hex(field["destination_va"]))
        pattern += re.escape(code[cursor:])
        hits = [m.start()+text["sh_addr"] for m in re.finditer(pattern, data, re.S)]
        print("text matches outside RELA", list(map(hex, hits)))
        assert hits == [va]
        bound = placed(code, fields, va)
        assert bound == target
        for n, field in enumerate(fields):
            wrong = fields.copy()
            wrong[n] = dict(field, operand_va=field["operand_va"]+8)
            assert placed(code, wrong, va) != target
        for bit in range(8*size):
            corrupt = bytearray(target)
            corrupt[bit//8] ^= 1 << (bit%8)
            assert corrupt != bound
        print("rejected", size*8, "bit flips and", len(fields), "wrong bindings")
        metrics = compare(code, target, fields)
        assert metrics["relocation_qualified"]
        print(metrics)
        records.append(dict(start=va, end=va+size, source_offset=len(bodies),
                            source_body_sha256=digest(code), target_body_sha256=digest(target),
                            target_hex=target.hex(), relocations=fields, unwind=rows, **metrics))
        bodies += code
    census = json.dumps(dict(target_sha256=SHA, records=records), indent=2) + "\n"
    for name, data in [("bodies.bin", bodies), ("census.json", census.encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data


if __name__ == "__main__":
    main()
