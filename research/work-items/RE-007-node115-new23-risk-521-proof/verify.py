"""Run at repository root. Only reconstructed Rust runs."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    raise SystemExit("assertions required")

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
target = Path("artifacts/node/115/hl-node")
assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
print("Linux x86-64 #115", digest)
elf = ELFFile(target.open("rb"))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
rows = {int(r["start_va"], 16): r for r in csv.DictReader(
    open("work/index/node-115-fde.tsv"), delimiter="\t")}
windows = {w["start"]: w for w in json.load(
    open("research/catalogue/byte-coverage.json"), object_pairs_hook=_strict_object_pairs_262_2234)["windows"] if w["target"] == "node115"}


def read(va, length):
    elf.stream.seek(next(elf.address_offsets(va, length)))
    return elf.stream.read(length)


def body(va):
    row = rows[va]
    fde = int(row["fde_va"], 16)
    _, cie, delta, size = struct.unpack("<IIiI", read(fde, 16))
    assert fde + 4 - cie == int(row["cie_va"], 16)
    assert fde + 8 + delta == va and va + size == int(row["end_va"], 16)
    data = read(va, size)
    w = windows[va]
    assert w["end"] == va + size
    assert hashlib.sha256(data).hexdigest() == w["target_body_sha256"]
    return data


def decode(va, data):
    code = {i.address: i for i in md.disasm(data, va)}
    assert sum(i.size for i in code.values()) == len(data)
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in code
    return code


def rip(i):
    mem = i.operands[-1].mem
    assert i.reg_name(mem.base) == "rip"
    return i.address + i.size + mem.disp


def show(i):
    print(f"  {i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def call(i):
    assert i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM
    return i.operands[0].imm


def check_name(name):
    if name != b"OutcomeDeployer":
        raise ValueError("wrong newtype")


def check_count(code, h):
    if code[h + 0x55].op_str != "ecx, 0x14":
        raise ValueError("wrong input width")


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError as err:
        print("rejected", err)
        return
    raise AssertionError("corruption accepted")


def compiled():
    crate = Path("src/node115-risk-outcome-rmp")
    build = Path("work/521t")
    args = ["-j2", "--offline", "--locked", "--release", "--manifest-path",
            str(crate / "Cargo.toml"), "--target-dir", str(build), "--test", "wire"]
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    for cmd in [["test", *args], ["rustc", *args, "--", "-C", "save-temps"]]:
        result = subprocess.run(["cargo", "+1.95.0", *cmd], capture_output=True, text=True)
        if result.returncode:
            raise SystemExit(result.stdout + result.stderr)
        if cmd[0] == "test":
            assert "test named_deployer ... ok" in result.stdout
            print("test named_deployer ... ok")
    found = []
    for path in (build / "release/deps").glob("wire-*.wire.*rcgu.o"):
        with path.open("rb") as stream:
            obj = ELFFile(stream)
            syms = obj.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if ("node115_risk_outcome_rmp" not in sym.name or
                        "OutcomeDeployer$GT$9serialize" not in sym.name or not sym["st_size"]):
                    continue
                index = sym["st_shndx"]
                section = obj.get_section(index)
                data = section.data()
                assert sym["st_value"] == 0 and len(data) == sym["st_size"]
                rel = obj.get_section_by_name(".rela" + section.name)
                assert rel["sh_info"] == index
                bindings = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                             syms.get_symbol(r["r_info_sym"]).name.split("17h")[0])
                            for r in rel.iter_relocations()]
                found.append((data, bindings))
    (data, bindings), = found
    print("OutcomeDeployer::serialize", len(data), data.hex())
    for b in bindings:
        print("  ELF offset type addend symbol", *b)
    assert bindings == [(63, 9, -4, "_ZN10impl_serde9serialize10to_hex_raw"),
                        (74, 4, -4, "_ZN3rmp6encode3str9write_str")]
    return data


built = compiled()
hex_fn = 0x2eabb50
assert "to_hex_raw" in windows[hex_fn]["label"]


def check_digits(table):
    if table != b"0123456789abcdef":
        raise ValueError("wrong hexadecimal alphabet")


formatter = decode(hex_fn, body(hex_fn))
prefix = formatter[0x2eabb62]
assert prefix.op_str == "word ptr [rdi], 0x7830"
show(prefix)
for pc in (0x2eabb89, 0x2eabbaa):
    show(formatter[pc])
    assert rip(formatter[pc]) == 0x455d40
digits = read(0x455d40, 16)
check_digits(digits)
print("455d40", digits.decode())
reject(check_digits, digits.upper())
rela = elf.get_section_by_name(".rela.dyn").data()
assert [(info, add) for addr, info, add in struct.iter_unpack("<QQq", rela)
        if addr == 0x64e4d08] == [(8, hex_fn)]
print("R_X86_64_RELATIVE 0x64e4d08 -> 0x2eabb50 to_hex_raw")

old = Path("research/work-items/RE-007-node115-risk-outcome-rmp")
records = {r["start"]: r for r in json.loads((old / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_262_2234)["records"]}
for va, site, h, nil, writer in [
    (0x4d7aa20, 0x4d7abb3, 0x52f1510, 0x52f0080, 0x57cf860),
    (0x3c04aa0, 0x3c04c37, 0x41a2540, 0x41997b0, 0x41c6610),
    (0x4d7adf0, 0x4d7af87, 0x52f4e40, 0x52f0170, 0x57cf5d0),
]:
    data = body(va)
    c = decode(va, data)
    r = records[va]
    start = r["source_offset"]
    prior = (old / "bodies.bin").read_bytes()[start:start+len(data)]
    diff = {i for i, (a, b) in enumerate(zip(prior, data)) if a != b}
    fields = {i for x in r["relocations"] for i in range(x["offset"], x["offset"]+4)}
    assert diff <= fields and len(data)-len(diff) == windows[va]["raw_equal_bytes"]
    print(f"{va:x} {windows[va]['component']} prior raw differences {len(diff)}/{len(data)} "
          f"in {len(fields)} relocation bytes")
    tag = site - 31
    assert c[tag].op_str == "byte ptr [r15 + 0x78], 1" and c[tag].mnemonic == "cmp"
    assert c[tag+5].mnemonic == "jne"
    assert c[tag+7].op_str == "r8, [r15 + 0x79]"
    name = read(rip(c[tag+11]), 15)
    check_name(name)
    assert c[site-8].op_str == "ecx, 0xf" and call(c[site]) == h
    other = c[tag+5].operands[0].imm
    assert call(c[other+8]) == nil
    for addr in [tag, tag+5, tag+7, tag+11, site-8, site, other+8]:
        show(c[addr])
    print(f"  {rip(c[tag+11]):x}", name.decode())
    n = decode(nil, body(nil))
    marker, = [i for i in n.values() if i.mnemonic == "mov" and i.op_str.endswith(", 0xc0")]
    show(marker)
    helper = body(h)
    code = decode(h, helper)
    assert len(helper) == 177 and code[h+25].op_str == "rcx, 0xa"
    assert code[h+29].mnemonic == "jne" and code[h+29].operands[0].imm == h+60
    check_count(code, h)
    assert code[h+90].op_str == "rdx, r8"
    assert rip(code[h+96]) == 0x64e4d08 and call(code[h+108]) == writer
    assert "write_str" in windows[writer]["label"]
    body(writer)
    for off in [25, 29, 80, 85, 90, 93, 96, 108]:
        show(code[h+off])
    # Compare whole instruction runs, leaving the ABI move and add/or visible.
    pairs = [(i, i+delta) for lo, hi, delta in
             [(28, 58, 32), (58, 84, 35), (88, 114, 35)] for i in range(lo, hi)]
    mismatch = [i for i, j in pairs if built[i] != helper[j]]
    assert set(mismatch) <= set(range(63, 67)) | set(range(74, 78))
    print(f"  shared runs raw differences {len(mismatch)}/{len(pairs)} offsets", *mismatch)
    if va == 0x4d7aa20:
        reject(check_name, name[:-1] + b"X")
