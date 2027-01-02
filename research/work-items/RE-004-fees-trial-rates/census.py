"""RE-004 fees. Validate the complete #115 fee trial converter and shared decimal wrapper."""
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
START = 0x36a5540
NUMBER = 0x421e4e0
WINDOW_PREFIX = "node115-fees-trial-rates-36a5540"
# Expected symbol fragment, relocation type, operand target and final function.
PARSE = ("3ext13parse_decimal", 9, 0x64e4e60, 0x43099f0)
FLOAT = ("3ext7Decimal6to_f64", 9, 0x64e4e68, 0x5c44b40)
DROP = ("drop_in_place$LT$ext..Error$GT$", 4, 0x42320d0, 0x42320d0)
LAST = ("3ext6number", 9, 0x64e6af0, NUMBER)
SPECS = {
    START: ("3app5rates", 904, [PARSE, FLOAT, DROP] * 3 + [LAST]),
    NUMBER: ("3ext6number", 336, [PARSE, FLOAT, DROP]),
}


def build_delta(records, bodies_sha, census_sha):
    row, helper = records
    assert helper["start"] == NUMBER
    assert row["start"] == START and row["end"] == START + 904
    base = HERE.relative_to(ROOT).as_posix()
    data = base + "/bodies.bin"
    evidence = base + "/census.json"
    window = dict(id=WINDOW_PREFIX, component="fees", target="node115",
                  label="Fee trial four-string conversion (0x36a5540)",
                  start=START, end=START+904, target_body_sha256=row["target_body_sha256"],
                  source=dict(path=data, encoding="binary", offset=0, length=904, body_sha256=row["source_body_sha256"]),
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
    objects = [ELFFile(io.BytesIO(path.read_bytes()))
               for crate in ("app", "ext")
               for path in sorted((ROOT / "work" / folder).glob(f"app.{crate}.*.o"))]
    funcs = [(obj, s) for obj in objects for s in obj.get_section_by_name(".symtab").iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC"]
    result = {}
    for va, (fragment, size, endpoints) in SPECS.items():
        (obj, fn), = [(o, s) for o, s in funcs if fragment in s.name]
        idx = fn["st_shndx"]
        sec = obj.get_section(idx)
        code = sec.data()
        assert obj["e_type"] == "ET_REL" and fn["st_value"] == 0 and fn["st_size"] == len(code)
        if folder == "trial-neg":
            result[va] = (len(code), digest(code))
            continue
        assert len(code) == size
        symbols = obj.get_section_by_name(".symtab")
        rel = obj.get_section_by_name(".rela" + sec.name)
        assert rel["sh_info"] == idx
        fields = []
        for r, (name, kind, addr, dest) in zip(rel.iter_relocations(), endpoints, strict=True):
            off = r["r_offset"]
            sym = symbols.get_symbol(r["r_info_sym"])
            assert (r["r_info_type"], r["r_addend"]) == (kind, -4)
            assert name in sym.name and code[off:off+4] == bytes(4)
            assert code[off-2:off] == b"\xff\x15" if kind == 9 else code[off-1] == 0xe8
            local, = [s for _, s in funcs if s.name == sym.name]
            fields.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=sym.name,
                               operand_va=addr, destination_va=dest, local_length=local["st_size"]))
        fr = obj.get_section_by_name(".rela.eh_frame")
        ref, = [r for r in fr.iter_relocations() if symbols.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
        assert ref["r_info_type"] == 2 and ref["r_addend"] == 0
        result[va] = (code, fields, unwind(obj, ref["r_offset"]-8, size, None))
    return result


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
    first = extract("trial-a")
    assert first == extract("trial-b")
    negative = extract("trial-neg")
    assert [negative[v][0] for v in SPECS] == [853, 201]
    print("compact negative sizes and hashes", negative)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    caller = body(0x3c18390, 1774)
    sites = [i.address for i in md.disasm(caller, 0x3c18390)
             if i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_IMM
             and i.operands[0].imm == START]
    assert sites == [0x3c184d6]
    print("trial caller", digest(caller), hex(sites[0]), read(sites[0], 19).hex())
    slots = {addr: dest for _, _, addr, dest in (PARSE, FLOAT, LAST)}
    rela = elf.get_section_by_name(".rela.dyn")
    assert rela["sh_entsize"] == 24
    found = [(addr, kind, value) for addr, kind, value in struct.iter_unpack("<QQq", rela.data())
             if addr in slots]
    assert sorted(found) == sorted((a, 8, v) for a, v in slots.items())
    for addr, _, value in found:
        print("RELATIVE", hex(addr), hex(value))
    for dest, size in [(PARSE[3], 502), (FLOAT[3], 669), (DROP[3], 842)]:
        print("uncredited endpoint", hex(dest), size, digest(body(dest, size)))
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
            if ins.mnemonic == "call":
                calls.append(ins.address + ins.size - 4 - va)
        assert calls == [r["offset"] for r in fields]
        pattern, cursor = b"", 0
        for field in fields:
            off = field["offset"]
            pattern += re.escape(code[cursor:off]) + b"...."
            cursor = off + 4
            print(hex(va+off), field["kind"], hex(field["operand_va"]),
                  "destination", hex(field["destination_va"]), "local size", field["local_length"])
        pattern += re.escape(code[cursor:])
        hits = [m.start()+text["sh_addr"] for m in re.finditer(pattern, data, re.S)]
        print("text matches outside RELA", list(map(hex, hits)))
        assert va in hits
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
