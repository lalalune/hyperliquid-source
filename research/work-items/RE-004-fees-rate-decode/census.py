"""RE-004 fees. Validate the complete #115 FeeRateMap messagepack wrapper."""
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
START = 0x36a5440
KEY = b"FeeRateMapSerde"
WINDOW_PREFIX = "node115-fees-rate-map-wire-36a5440"
SIBLINGS = {0x27667a0: (0x5f70d5, 0x17c4630), 0x5497a80: (0x929be6, 0x47c0210)}
BINDINGS = (0x79d4bf, 0x2f58790)


def build_delta(records, bodies_sha, census_sha):
    row, = records
    assert row["start"] == START and row["end"] == START + 96
    base = HERE.relative_to(ROOT).as_posix()
    data = base + "/bodies.bin"
    evidence = base + "/census.json"
    window = dict(id=WINDOW_PREFIX, component="fees", target="node115",
                  label="FeeRateMap MessagePack deserialize (0x36a5440)",
                  start=START, end=START+96, target_body_sha256=row["target_body_sha256"],
                  source=dict(path=data, encoding="binary", offset=0, length=96, body_sha256=bodies_sha),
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
    archive = ROOT / "work" / folder / "release/libfees_rate_decode.rlib"
    objects = []
    for name in sp.check_output(["ar", "t", archive], text=True).splitlines():
        if name.endswith(".o"):
            objects.append(ELFFile(io.BytesIO(sp.check_output(["ar", "p", archive, name]))))
    funcs = [(obj, s) for obj in objects for s in obj.get_section_by_name(".symtab").iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC"]
    (obj, fn), = [(o, s) for o, s in funcs if "fees_rate_decode6decode17h" in s.name]
    idx = fn["st_shndx"]
    sec = obj.get_section(idx)
    code = sec.data()
    assert fn["st_value"] == 0 and fn["st_size"] == len(code)
    if folder == "rate-neg":
        return len(code)
    assert len(code) == 96 and obj["e_type"] == "ET_REL"
    symbols = obj.get_section_by_name(".symtab")
    rel = obj.get_section_by_name(".rela" + sec.name)
    assert rel["sh_info"] == idx
    fields = []
    for r, (off, kind), addr in zip(rel.iter_relocations(), [(11, 2), (26, 4)], BINDINGS, strict=True):
        sym = symbols.get_symbol(r["r_info_sym"])
        assert (r["r_offset"], r["r_info_type"], r["r_addend"]) == (off, kind, -4)
        assert code[off:off+4] == bytes(4) and sym["st_value"] == 0
        if kind == 2:
            data = obj.get_section(sym["st_shndx"])
            assert data.data() == KEY
            label = data.name
        else:
            label = sym.name
            assert "deserialize_newtype_struct" in label and "rmp_serde" in label
            helper, = [s for o, s in funcs if s.name == label]
            print(folder, "local callee size", helper["st_size"])
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=label, symbol_va=addr))
    fr = obj.get_section_by_name(".rela.eh_frame")
    ref, = [r for r in fr.iter_relocations() if symbols.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
    assert ref["r_info_type"] == 2 and ref["r_addend"] == 0
    return code, fields, unwind(obj, ref["r_offset"]-8, 96, None)


def placed(source, fields, start, bindings):
    out = bytearray(source)
    for row, addr in zip(fields, bindings, strict=True):
        off = row["offset"]
        struct.pack_into("<i", out, off, addr + row["addend"] - start - off)
    return bytes(out)


def main():
    if not __debug__:
        sys.exit("assertions required")
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert digest(image) == SHA
    elf = ELFFile(io.BytesIO(image))
    print("node #115", SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(sp.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    code, fields, rows = extract("rate-a")
    assert (code, fields, rows) == extract("rate-b")
    neg = extract("rate-neg")
    assert neg != len(code)
    print("two builds", digest(code), "one-CGU negative length", neg)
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
    target = body(START, 96)
    fva = int(fdes[START]["fde_va"], 16)
    assert rows == unwind(elf, fva-elf.get_section_by_name(".eh_frame")["sh_addr"], 96, START)
    print("fde", hex(fva), rows)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(target, START))
    assert ins[-1].mnemonic == "ret" and sum(i.size for i in ins) == 96
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].imm in {j.address for j in ins}
        print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())
    def prior(packet, va, size, label):
        doc = json.loads((HERE.parent / packet / "census.json").read_bytes())
        rec, = [r for r in doc["windows"] if r["start"] == va]
        assert doc["target_sha256"] == SHA and label in rec["symbol"]
        data = body(va, size)
        assert rec["target_body_sha256"] == digest(data)
        print(label, hex(va), digest(data))
        return data
    caller = prior("RE-008-alt-top-state-trackers", 0x337dc30, 15017, "FeeSchedule")
    calls = [i.address for i in md.disasm(caller, 0x337dc30)
             if i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_IMM
             and i.operands[0].imm == START]
    print("FeeSchedule calls", list(map(hex, calls)))
    assert 0x337e037 in calls
    helper = prior("RE-008-alt-exchange-book-rmp", BINDINGS[1], 3806, "FeeRateMapSerde")
    assert read(BINDINGS[0], len(KEY)) == KEY
    bound = placed(code, fields, START, BINDINGS)
    assert bound == target
    sec = elf.get_section_by_name(".text")
    pattern = re.escape(code[:11]) + b"...." + re.escape(code[15:26]) + b"...." + re.escape(code[30:])
    hits = {m.start()+sec["sh_addr"] for m in re.finditer(pattern, sec.data(), re.S)}
    assert hits == {START, *SIBLINGS}
    for va, pair in SIBLINGS.items():
        assert placed(code, fields, va, pair) == body(va, 96)
        assert read(pair[0], len(KEY)) == KEY
        twin = body(pair[1], 3806)
        print("excluded", hex(va), "helper", hex(pair[1]), "different bytes", sum(a != b for a,b in zip(helper,twin)))
        assert helper != twin and placed(code, fields, START, pair) != target
    for bit in range(96*8):
        corrupt = bytearray(target)
        corrupt[bit//8] ^= 1 << (bit%8)
        assert corrupt != bound
    print("rejected 768 bit flips including both displacements")
    metrics = compare(code, target, fields)
    assert metrics["relocation_qualified"]
    print(metrics)
    record = dict(start=START, end=START+96, source_offset=0, source_body_sha256=digest(code),
                  target_body_sha256=digest(target), relocations=fields, unwind=rows,
                  target_hex=target.hex(), **metrics)
    census = json.dumps(dict(target_sha256=SHA, records=[record]), indent=2, sort_keys=True) + "\n"
    for name, data in [("bodies.bin", code), ("census.json", census.encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data


if __name__ == "__main__":
    main()
