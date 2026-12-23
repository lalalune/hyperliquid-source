"""RE-002 #3929. Offline source placement of the reserve LTV caller."""
import hashlib
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST = ["rustc", "+1.95.0"]
START = 0x4215700
digest = lambda b: hashlib.sha256(b).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def replay(tmp):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(data) == SHA, "ELF digest")
    elf = ELFFile(io.BytesIO(data))
    print("RE-002 #3929 node #115 Linux AMD64", SHA)
    path = HERE.parent / "RE-002-node115-whole-dep-compiler-builtins-proof/verify.py"
    check(digest(path.read_bytes()) == "ce81faa9343b6116c7bc21f4978cc7db3d3feb20816f7fd35836961744ef8be8",
          "prior replay revision")
    prior = runpy.run_path(str(path))
    vendor = prior["prior"]("node115-vendor-inventory/inventory.json")
    build = prior["prior"]("build-provenance/provenance-115.json")
    comment = elf.get_section_by_name(".comment").data()
    commit = prior["COMMIT"]
    check(vendor["target"]["sha256"] == build["sha256"] == SHA and
          vendor["rustc"].encode() in comment and ("LLD " + vendor["lld"]).encode() in comment and
          commit.encode() in data and commit.encode() in subprocess.check_output(RUST + ["-Vv"]) and
          any(f["key"] == "rustc.commit_path" and f["value"] == commit for f in build["facts"]) and
          not re.search("compiler[-_]builtins", json.dumps([vendor["vendored"], vendor["forks"]]), re.I),
          "provenance")
    print(vendor["rustc"], commit, "LLD", vendor["lld"], "capstone", capstone.__version__,
          "pyelftools", elftools.__version__)
    text = elf.get_section_by_name(".text")
    code, base = text.data(), text["sh_addr"]
    ranges = prior["fdes"](elf)
    stop = ranges[START]
    target = code[START-base:stop-base]
    check(len(target) == 245, "LTV FDE")
    funcs = prior["source_replay"](tmp, code, base)
    row, = [r for r in prior["prior"]("node115-compiler-builtins-arithmetic-link/comparison.json")["rows"]
            if r["symbol"] == "__udivti3"]
    check(not row["relocations"], "division has external dependencies")
    helper, = [a for a, end in ranges.items() if end-a == row["bytes"] and
               digest(code[a-base:end-base]) == row["source_body_sha256"]]
    check(funcs[helper] == ranges[helper], "fresh helper")
    print("__udivti3 unique FDE", hex(helper), row["bytes"], row["source_body_sha256"])

    def reached(start, ends):
        return {a: (end, op, args) for end, a, op, args in
                prior["reachable"](code, base, start, ranges[start], ends)}

    curve = 0x4493270
    sites = [0x4493335, 0x44933fa, 0x44934bf, 0x449358e]
    calls = reached(curve, {a+5 for a in sites})
    parser, = {int(calls[a][2], 16) for a in sites if calls[a][1] == "call"}
    check(all(calls[a][1] == "call" for a in sites) and ranges[parser]-parser == 355, "curve peer")
    print("curve", hex(curve), "calls", *map(hex, sites), "fraction", hex(parser))
    constants = {}
    ro = elf.get_section_by_name(".rodata")
    for start, pc, expected in [(0x36a0d80, 0x36a0f54, "divsd"), (0x36a58d0, 0x36a59e2, "movsd")]:
        end, op, args = reached(start, {pc+8})[pc]
        check(op == expected and "[rip" in args, "peer operand")
        addr = end + struct.unpack_from("<i", code, end-base-4)[0]
        pos = addr - ro["sh_addr"]
        check(0 <= pos <= ro.data_size-8, "rodata")
        value = ro.data()[pos:pos+8]
        constants[value] = addr
        print("peer", hex(start), hex(pc), op, hex(addr), value.hex(), struct.unpack("<d", value)[0])

    rela = elf.get_section_by_name(".rela.dyn").data()
    got = elf.get_section_by_name(".got")

    def slot(blob, dest):
        result, = [a for a, info, value in struct.iter_unpack("<QQq", blob)
                   if info == 8 and value == dest and 0 <= a-got["sh_addr"] < got.data_size]
        return result

    print("RELATIVE caller", hex(slot(rela, START)), "division", hex(slot(rela, helper)))
    flags = ["--target=x86_64-unknown-linux-gnu", "-Coverflow-checks=yes", "-Copt-level=3"]
    src = HERE / "ltv.rs"
    subprocess.run(RUST + flags + ["--crate-type=lib", "--emit=obj", src, "-o", tmp/"ltv.o"], check=True)
    obj = ELFFile(io.BytesIO((tmp/"ltv.o").read_bytes()))
    raw = obj.get_section_by_name(".text.ltv").data()
    symbols = obj.get_section_by_name(".symtab")
    check(len(raw) == len(target) == symbols.get_symbol_by_name("ltv")[0]["st_size"], "extent")
    diff = [i for i, (a, b) in enumerate(zip(raw, target)) if a != b]
    print("object .text.ltv", raw.hex())
    print("raw differences", len(diff), *diff)
    print("target", digest(target))
    fields = []
    for r in obj.get_section_by_name(".rela.text.ltv").iter_relocations():
        off, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
        sym = symbols.get_symbol(r["r_info_sym"])
        idx, val = sym["st_shndx"], sym["st_value"]
        name = sym.name or obj.get_section(idx).name
        check(add == -4 and raw[off:off+4] == bytes(4), "object RELA")
        if kind == 2:
            addr = constants[obj.get_section(idx).data()[val:val+8]]
        elif kind == 4:
            check("8fraction" in name and val == 0, "parser symbol")
            addr = parser
        else:
            check(kind == 9 and name == "__udivti3", "builtin symbol")
            addr = slot(rela, helper)
        print("RELA", off, kind, name, add, hex(addr))
        fields.append((off, kind, addr, add))
    check(sorted(k for _, k, _, _ in fields) == [2]*6 + [4, 9], "relocation census")

    def compare(blob):
        for off, kind, addr, add in fields:
            dest = slot(blob, helper) if kind == 9 else addr
            if struct.unpack_from("<i", target, off)[0] != dest + add - START - off:
                raise ValueError(f"displacement {off}")
        fixed = {i for off, *_ in fields for i in range(off, off+4)}
        check(len(fixed) == 32 and set(diff) <= fixed, "non-relocation bytes")

    compare(rela)
    cfg = reached(START, range(START+1, stop+1))
    check(sorted(i for pc, (end, _, _) in cfg.items() for i in range(pc, end))
          == list(range(START, stop)), "CFG coverage")
    print("CFG instructions", len(cfg), "raw equal", 245-len(diff), "placed 245/245")
    corrupt = bytearray(rela)
    i, j = [rela.index(struct.pack("<QQq", slot(rela, a), 8, a))+16 for a in (helper, START)]
    corrupt[i:i+8], corrupt[j:j+8] = corrupt[j:j+8], corrupt[i:i+8]
    try:
        compare(corrupt)
    except ValueError as exc:
        check(str(exc) == "displacement 190", "wrong control")
        print("swapped RELATIVE addends rejected", exc)
    else:
        raise ValueError("accepted corrupt RELA")

    frame = obj.get_section_by_name(".eh_frame").data()
    rel, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if obj.get_section(symbols.get_symbol(r["r_info_sym"])["st_shndx"]).name == ".text.ltv"]
    pos = rel["r_offset"]-8
    check(rel["r_info_type"] == 2 and rel["r_addend"] == 0 and
          struct.unpack_from("<IIi", frame, pos) == (40, pos+4, 0), "object FDE")
    hdr = elf.get_section_by_name(".eh_frame_hdr")
    h = hdr["sh_addr"]
    va, = [h+b for a, b in struct.iter_unpack("<ii", hdr.data()[12:]) if h+a == START]
    sec = elf.get_section_by_name(".eh_frame")
    p = va-sec["sh_addr"]
    fde = sec.data()[p:p+40]
    size, delta, pc = struct.unpack_from("<IIi", fde)
    cie = p+4-delta
    check(size == 36 and pc == START-va-8 and frame[:24] == sec.data()[cie:cie+24]
          and frame[pos+12:pos+40] == fde[12:] and frame[pos+40:pos+44] == bytes(4), "CFI")
    print("FDE object", frame[pos:pos+44].hex(), "target", hex(va), fde.hex())
    print("CIE identical 24; range/augmentation/CFI identical 28; object 4 extra NOPs")
    subprocess.run(RUST + flags + ["--test", src, "-o", tmp/"tests"], check=True)
    result = subprocess.check_output([tmp/"tests"])
    check(b"1 passed" in result, "Rust boundaries")
    print("tests::scaled_boundaries ok (9 cases)")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        replay(Path(tmp))
