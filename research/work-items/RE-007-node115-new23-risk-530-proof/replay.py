"""Offline #115 rank scan dispatcher and cleanup proof. MIT."""
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-007-node115-risk-rank-scan"))
import verify as prior

ROOT = HERE.parents[2]
BASE = 0x3d9e0b0
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def build():
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    assert version == prior.RUSTC_VERSION
    print(version, "capstone", capstone.__version__)
    scratch = ROOT / "work/r530"
    env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS="12",
               RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0")
    cmd = ["cargo", "+1.95.0", "build", "--manifest-path",
           "src/node115-risk-rank-scan/Cargo.toml", "--locked", "--offline",
           "--release", "-j2", "--target-dir", "work/r530", "--message-format=json"]
    scratch.mkdir(parents=True, exist_ok=True)
    with (scratch / "build.log").open("w") as log:
        output = subprocess.check_output(cmd, cwd=ROOT, env=env, stderr=log)
    print(" ".join(cmd), "PASS")
    deps = scratch / "release/deps"
    test = scratch / "scan_test"
    args = ["rustc", "+1.95.0", "--test", "--edition=2021", "-O", "-Coverflow-checks=yes",
            "-L", f"dependency={deps}", "-o", str(test), "-"]
    for event in map(json.loads, output.splitlines()):
        if event["reason"] == "compiler-artifact":
            dep = event["target"]["name"]
            if dep in ("indexmap", "rayon", "tikv_jemallocator", "risk", "rows"):
                lib, = [f for f in event["filenames"] if f.endswith(".rlib")]
                args.extend(["--extern", f"{dep}={lib}"])
        if event["reason"] == "build-script-executed":
            for path in event["linked_paths"]:
                args.extend(["-L", path])
    src = ROOT / "src/node115-risk-rank-scan"
    data = (src / "main.rs").read_bytes() + b"\n" + (HERE / "scan_test.rs").read_bytes()
    subprocess.run(args, cwd=src, input=data, check=True)
    result = subprocess.check_output([test], text=True)
    assert "1 passed; 0 failed" in result
    print(next(line for line in result.splitlines() if line.startswith("test tests::")))
    release = scratch / "release"
    binary, = [f for f in sorted((release / "deps").glob("recon-????????????????"))
               if f.samefile(release / "recon")]
    funcs = {}
    objects = {}
    for path in sorted(binary.parent.glob(binary.name + ".recon.*-cgu.*.rcgu.o")):
        found = prior.functions(path.read_bytes())
        funcs.update(found)
        objects.update(dict.fromkeys(found, path))
    name, = [n for n in funcs if all(s in n for s in
             ("ParallelExtend", "par_extend", "FilterMap", "ParIter", "Account", "ranked_all"))]
    return funcs, name, objects[name]


def insns(data, start):
    seq = list(CS.disasm(data, start))
    assert sum(i.size for i in seq) == len(data)
    return {i.address: i for i in seq}


def compare_args(data):
    # Both predecessors converge before either temporary is defined.
    code = insns(data, BASE)
    temps = {}
    stack = []
    for va, i in code.items():
        off = va - BASE
        if not 81 <= off <= 149:
            continue
        if off in (81, 86):
            assert i.mnemonic == "lea" and i.operands[0].reg in (capstone.x86.X86_REG_R10,
                                                                  capstone.x86.X86_REG_R11)
            mem = i.operands[1].mem
            assert mem.base == capstone.x86.X86_REG_RSP and not mem.index
            temps[i.operands[0].reg] = mem.disp
        elif off in (143, 145):
            assert i.mnemonic == "push"
            stack.append(temps[i.operands[0].reg])
        elif off < 149:
            read, written = i.regs_access()
            assert not set(temps).intersection(read + written)
            assert not (i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL))
    assert stack == [88, 16]
    return stack


def rejected(check, data, index):
    bad = bytearray(data)
    bad[index] ^= 1
    try:
        check(bytes(bad))
    except AssertionError:
        print("rejected", check.__name__, "bit flip at", hex(index))
        return
    raise ValueError("mutation survived")


def frame(t, obj, name):
    def read(section, va, size):
        s = t.secs[section]
        assert s["addr"] <= va <= s["addr"] + s["size"] - size
        off = s["offset"] + va - s["addr"]
        return t.blob[off:off + size]

    ptr = t._fdes[0][BASE]
    fde = read(".eh_frame", ptr, 148)
    assert struct.unpack_from("<I", fde)[0] == 144 and fde[16] == 4
    lsda = ptr + 17 + struct.unpack_from("<i", fde, 17)[0]
    cie = ptr + 4 - struct.unpack_from("<I", fde, 4)[0]
    assert (ptr, cie, lsda) == (0x1268bec, 0x103d604, 0x30a9f4)
    rela = obj.get_section_by_name(".rela.eh_frame")
    syms = obj.get_section(rela["sh_link"])
    fields = {r["r_offset"]: (obj.get_section(syms.get_symbol(r["r_info_sym"])["st_shndx"]).name,
                               r["r_info_type"], r["r_addend"])
              for r in rela.iter_relocations()
              if isinstance(syms.get_symbol(r["r_info_sym"])["st_shndx"], int)}
    pos, = [k - 8 for k, val in fields.items() if val == (".text." + name, 2, 0)]
    table = ".gcc_except_table." + name
    assert fields[pos + 17] == (table, 2, 0)
    raw = obj.get_section_by_name(".eh_frame").data()[pos:pos+148]
    assert [i for i in range(148) if raw[i] != fde[i] and
            i not in {*range(4, 12), *range(17, 21)}] == []
    print("object FDE", raw.hex(), "PC32 +8 text +17 LSDA")
    print("target FDE", hex(ptr), fde.hex(), "CIE", hex(cie), "LSDA", hex(lsda))
    body = obj.get_section_by_name(table).data()
    assert len(body) == 56 and obj.get_section_by_name(".rela" + table) is None
    target = read(".gcc_except_table", lsda, len(body))

    def check_lsda(candidate):
        assert candidate == target

    check_lsda(body)
    print("LSDA", body.hex())
    rejected(check_lsda, body, 25)
    return body


def landings(body, code):
    assert body[:4] == bytes([255, 155, 49, 1])
    it = iter(body[5:5+body[4]])

    def uleb(first):
        return first if first < 128 else (first & 127) + 128 * uleb(next(it))

    edges = {}
    for first in it:
        begin, length, pad, action = uleb(first), uleb(next(it)), uleb(next(it)), uleb(next(it))
        if pad:
            assert BASE + pad in code
            for addr, i in code.items():
                if begin <= addr - BASE < begin + length and i.mnemonic == "call":
                    edges[addr] = (BASE + pad, action)
    print("call -> landing/action", [(hex(k), hex(p), a) for k, (p, a) in edges.items()])
    assert edges[0x3d9e2bb] == (0x3d9e338, 0)
    assert edges[0x3d9e32e] == edges[0x3d9e18f] == (0x3d9e36e, 0)
    assert edges[0x3d9e367] == edges[0x3d9e376] == (0x3d9e383, 1)


def compare(t, funcs, name, address, expected):
    built, rows = funcs[name]
    assert len(built) == t.fde_extent(address)
    target = t.read(address, len(built))
    print(hex(address), name, len(built), "raw equal", sum(a == b for a, b in zip(built, target)))
    print("object hex", built.hex())
    code = insns(target, address)
    mask = set()
    for r in prior.resolve(rows, target, address):
        k = r["offset"]
        assert r["width"] == 4 and r["kind"] in (2, 4, 9) and r["addend"] == -4
        i, = [i for i in code.values() if i.address + i.size == address + k + 4]
        assert i.address + (i.imm_offset if r["kind"] == 4 else i.disp_offset) == address + k
        mask.update(range(k, k+4))
        print(k, r["kind"], r["addend"], r["resolved"], r["symbol"])
    diff = [i for i in range(len(built)) if i not in mask and built[i] != target[i]]
    print("nonreloc differences", diff)
    assert diff == expected
    return built, rows, code


def main():
    t = prior.Target()
    print("node115", prior.sha(t.blob))
    funcs, name, path = build()
    built, rows, code = compare(t, funcs, name, BASE, [85, 90, 144, 146])
    dests = [0x5bbd780, 0x64e4e70, 0x3ebe180, 0x647a740, 0x64df520,
             0x64df4a0, 0x64df508, 0x64df4a0, 0x43bd910, 0x43bd910,
             0x64df4a0, 0x4591d90, 0x4591d90, 0x63f0a50, 0x64df4c0]
    assert [int(r["resolved"], 16) for r in rows] == dests
    got = {0x64df4c0: 0x1680cab, 0x64df520: 0x1681da0, 0x64e4e70: 0x5bbc210,
           0x64df4a0: 0x635de30}
    sec = t.secs[".rela.dyn"]
    entries = struct.iter_unpack("<QQq", t.blob[sec["offset"]:][:sec["size"]])
    rel = {va: (info, add) for va, info, add in entries if va in got or va == 0x64df508}
    for slot, entry in got.items():
        assert rel[slot] == (8, entry)
        print("RELATIVE", hex(slot), hex(entry))
    info, add = rel[0x64df508]
    assert info & 0xffffffff == 6 and add == 0
    with prior.TARGET.open("rb") as stream:
        sym = ELFFile(stream).get_section_by_name(".dynsym").get_symbol(info >> 32)
        assert sym.name == "memcpy"
        print("GLOB_DAT", hex(0x64df508), sym.name)
    for index, fragment in [(8, "do_reserve_and_handle"), (11, "linked_list")]:
        symbol = rows[index]["symbol"]
        assert fragment in symbol and rows[index+1]["symbol"] == symbol
        compare(t, funcs, symbol, dests[index], [])
    assert "bridge_producer_consumer" in rows[2]["symbol"]
    assert "ranked_all" in rows[2]["symbol"]
    for addr, size, site, to in [(0x3c6dc40, 389, 0x3c6dc80, BASE),
                                 (BASE, 729, 0x3d9e145, 0x3ebe180),
                                 (0x3ebe180, 618, 0x3ebe1f9, 0x3914de0)]:
        assert t.fde_extent(addr) == size
        call = insns(t.read(addr, size), addr)[site]
        assert call.mnemonic == "call" and call.operands[0].imm == to
        print(hex(site), call.mnemonic, call.op_str)
    src = insns(built, BASE)
    for addr, i in code.items():
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].imm in code
            assert not BASE + 81 < i.operands[0].imm <= BASE + 149
        if addr - BASE in (81, 86, 143, 145) or i.mnemonic in ("call", "imul", "ja"):
            print(hex(addr), i.mnemonic, i.op_str, "object", src[addr].op_str)
    target = t.read(BASE, 729)
    assert compare_args(built) == compare_args(target)
    rejected(compare_args, built, 85)
    rejected(compare_args, target, 144)
    with path.open("rb") as stream:
        obj = ELFFile(stream)
        landings(frame(t, obj, name), code)
        loc = obj.get_section_by_name(rows[3]["symbol"]).data()
        file, line, col = prior.target_location(t, dests[3])
        assert struct.unpack_from("<II", loc, 16) == (line, col) == (204, 1)
        suffix = b"library/core/src/iter/traits/accum.rs"
        assert file.endswith(suffix.decode())
        reloc, = obj.get_section_by_name(".rela" + rows[3]["symbol"]).iter_relocations()
        assert (reloc["r_offset"], reloc["r_info_type"]) == (0, 1)
        ref = obj.get_section_by_name(".symtab").get_symbol(reloc["r_info_sym"])
        offset = ref["st_value"] + reloc["r_addend"]
        length, = struct.unpack_from("<Q", loc, 8)
        assert obj.get_section(ref["st_shndx"]).data()[offset:offset+length].endswith(suffix)
        print("object Location line/column", loc[16:].hex(), "R_X86_64_64", offset, suffix.decode())
        print("overflow location", file, line, col)
    print("PASS")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    main()
