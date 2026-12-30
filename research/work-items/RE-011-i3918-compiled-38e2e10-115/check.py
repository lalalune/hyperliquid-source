# SPDX-License-Identifier: MIT
import hashlib
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "1e748733b7cbc798e1434b6ac524f0c1ff2ab456fe201501e6497c8417a4fc33"
HERE = Path(__file__).resolve().parent
START = 0x38e2e10
dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
dis.detail = True
sha = lambda b: hashlib.sha256(b).hexdigest()


def build(tmp, archive, mode):
    with tarfile.open(archive) as tar:
        for entry in tar:
            path = Path(entry.name)
            if entry.isfile() and path.parts[:2] == ("bytes-1.11.1", "src"):
                dest = tmp.joinpath(*path.parts[1:])
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(tar.extractfile(entry).read())

    def rust(*args):
        cmd = ["rustc", "+1.95.0", "--edition=2021", "--target",
               "x86_64-unknown-linux-gnu", "-O", "-Coverflow-checks=yes",
               "-Ccodegen-units=1", *args]
        print("argv", cmd)
        subprocess.run(cmd, cwd=tmp, check=True)

    opts = ["--crate-name", "bytes", "--cfg", 'feature="std"', "src/lib.rs"]
    code = (HERE / "margin.rs").read_text(encoding="utf-8")
    obj = ["--crate-type=lib", "--emit=obj", "-o", "margin.o"]
    if mode == "baseline":
        rust(*opts, "--crate-type=rlib", "-o", "libbytes.rlib")
        (tmp / "margin.rs").write_text("extern crate alloc;\n" +
                                        code.replace("crate::Bytes", "bytes::Bytes"), encoding="utf-8")
        rust("margin.rs", "--extern", "bytes=libbytes.rlib", *obj)
    else:
        (tmp / "src/margin.rs").write_text(code, encoding="utf-8")
        with (tmp / "src/lib.rs").open("a") as f:
            f.write("\nmod margin;\n")
        rust(*opts, *obj)
    return (tmp / "margin.o").read_bytes()


def decode(data, address=0):
    items = list(dis.disasm(data, address))
    assert sum(i.size for i in items) == len(data)
    for i in items:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return {i.address: i for i in items}


def relocs(obj, section):
    tab = obj.get_section_by_name(".symtab")
    rs = obj.get_section_by_name(".rela" + section.name)
    result = {}
    if rs:
        for r in rs.iter_relocations():
            pos = r["r_offset"]
            sym = tab.get_symbol(r["r_info_sym"])
            name = sym.name or obj.get_section(sym["st_shndx"]).name
            assert pos not in result
            result[pos] = (r["r_info_type"], r["r_addend"], name)
            print(f"rel +{pos:x}", *result[pos])
    return result


def target(stream):
    assert hashlib.file_digest(stream, "sha256").hexdigest() == NODE
    elf = ELFFile(stream)
    eh = elf.get_section_by_name(".eh_frame")
    pos = 0x578a70
    stream.seek(eh["sh_offset"] + pos)
    size, back, delta, span = struct.unpack("<IIiI", stream.read(16))
    assert (size, pos + 4 - back, eh["sh_addr"] + pos + 8 + delta, span) == (
        0x50, 0x39672c, START, 2016)
    hdr = elf.get_section_by_name(".eh_frame_hdr")
    raw = hdr.data()
    assert raw[:4] == bytes([1,27,3,59])
    base = hdr["sh_addr"]
    index = {base+x:base+y for x,y in struct.iter_unpack("<ii",raw[12:])}
    for va, length in sorted({pair for _,_,rows in ROWS for pair in rows}):
        fde = index[va]
        stream.seek(eh["sh_offset"] + fde - eh["sh_addr"] + 8)
        rel, extent = struct.unpack("<iI",stream.read(8))
        assert (fde + 8 + rel, extent) == (va,length)
        print("helper FDE",hex(fde),hex(va),extent)
    text = elf.get_section_by_name(".text")

    def read(va, length):
        off = va - text["sh_addr"]
        assert 0 <= off <= text["sh_size"] - length
        stream.seek(text["sh_offset"] + off)
        return stream.read(length)

    print("FDE", hex(START), span, sha(read(START, span)))
    ins = {}
    for a, b in [(START, 0x38e2e81), (0x38e3172, 0x38e330c),
                 (0x38e33aa, 0x38e33f6), (0x38e34ff, 0x38e351f)]:
        ins.update(decode(read(a, b-a), a))
    dyn = {}
    for addr, info, value in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if info == 8:
            assert addr not in dyn
            dyn[addr] = value
    return read, ins, dyn


def got(i):
    mem = i.operands[-1].mem
    assert mem.base == cs.x86.X86_REG_RIP and not mem.index
    return i.address + i.size + mem.disp


# Slot order in the compiled dependency. Extents from #115 FDEs.
ROWS = [
    ("odd", 0x64040c0, [(0x161c5d0,71), (0x161c7b0,101), (0x161c670,312),
                        (0x161c5b0,22), (0x161c3f0,202)]),
    ("even", 0x64040e8, [(0x161c620,75), (0x161c960,105), (0x161c820,316),
                         (0x161c5b0,22), (0x161c4c0,225)])]


def helper(obj, sym, read, addr, length):
    sec = obj.get_section(sym["st_shndx"])
    src, dst = sec.data(), read(addr, length)
    assert sym["st_value"] == 0 and sym["st_size"] == len(src)
    print(hex(addr), sym.name, len(src), sha(src), length, sha(dst))
    if len(src) != length:
        return "extent"
    mask = set()
    for off, (kind, _, _) in relocs(obj, sec).items():
        assert kind in (2, 4, 9) and off + 4 <= length
        mask.update(range(off, off + 4))
    diff = {i for i in range(length) if src[i] != dst[i]}
    print("raw differences", sorted(diff), "outside", sorted(diff-mask))
    for i in sorted(diff-mask):
        print("nonreloc",hex(addr+i),"object",hex(src[i]),"target",hex(dst[i]))
    return "different" if diff-mask else "reloc" if diff else "raw"


def compare(obj, read, target_ins, dyn, src, rel):
    syms = {s.name:s for s in obj.get_section_by_name(".symtab").iter_symbols()}
    def ref(pc):
        i = src[pc]
        kind, add, name = rel[pc + i.disp_offset]
        assert kind == 9 and add == -4 and i.disp_size == 4
        return name

    results = {}
    for (parity, table, rows), (a, b, x, y) in zip(ROWS, [
            (0x38e3297, 0x38e33db, 0xf9, 0x17f),
            (0x38e329e, 0x38e3300, 0x100, 0x14d)]):
        assert target_ins[a].mnemonic == src[x].mnemonic == ("mov" if parity == "odd" else "cmove")
        assert dyn[got(target_ins[a])] == table
        print(parity, hex(got(target_ins[a])), hex(table), hex(got(target_ins[b])))
        assert "PROMOTABLE_" + parity.upper() + "_VTABLE" in ref(x)
        sym = syms[ref(x)]
        sec = obj.get_section(sym["st_shndx"])
        assert sym["st_size"] == sec.data_size == 40
        slots = relocs(obj, sec)
        assert sorted(slots) == list(range(0,40,8))
        for j, ((addr, size), role) in enumerate(zip(rows, ["clone","to_vec","to_mut","is_unique","drop"])):
            kind, add, name = slots[j*8]
            expected = "promotable_" + ("" if j == 3 else parity + "_") + role
            assert kind == 1 and add == 0 and expected + "17h" in name
            assert dyn[table+j*8] == addr
            if j == 4:
                assert dyn[got(target_ins[b])] == addr and ref(y) == name
            if addr not in results:
                results[addr] = helper(obj, syms[name], read, addr, size)
    print("unique helper results", {hex(k):v for k,v in results.items()})
    return results


def success(items, start, end, out, gas):
    # Trace the qword moves from the matched descriptor through the success block.
    stack = {8:"out", 16:"table", 24:"ptr", 32:"length", 40:"tag"}
    regs = {out:"out", gas:"gas"}
    writes = []
    for pc, ins in items.items():
        if start <= pc < end:
            assert ins.mnemonic == "mov"
            dst, src = ins.operands
            assert dst.size == src.size == 8
            if dst.type == cs.x86.X86_OP_REG:
                assert src.type == cs.x86.X86_OP_MEM and src.mem.base == cs.x86.X86_REG_RSP
                assert not src.mem.index
                regs[ins.reg_name(dst.reg)] = stack[src.mem.disp]
            else:
                assert regs[ins.reg_name(dst.mem.base)] == "out" and not dst.mem.index
                writes.append((dst.mem.disp, regs[ins.reg_name(src.reg)]))
    assert writes == [(16,"length"), (24,"tag"), (0,"table"), (8,"ptr"), (32,"gas")]
    print("success", hex(start), writes)


def branches(ins, src):
    for items, branch, dest, odd, drop, check in [
        (ins,0x38e32d1,0x38e33aa,0x38e32fa,0x38e33db,0x38e32c2),
        (src,0x139,0x156,0x14b,0x17f,0x12e)]:
        assert items[branch].mnemonic == "jbe" and items[branch].operands[0].imm == dest
        assert items[odd].mnemonic == "jne" and items[odd].operands[0].imm == drop
        assert items[check].mnemonic == "add" and items[check].operands[1].imm == 5224
    for pc, other in [(0x38e32a6,0xf5),(0x38e32d7,0x13b),(0x38e32f6,0x147)]:
        assert ins[pc].bytes == src[other].bytes
    assert ins[0x38e2e30].operands[1].imm == src[0x127].operands[1].imm == 5
    success(ins,0x38e33aa,0x38e33d6,"rdi","rbx")
    success(src,0x156,0x17d,"rbx","rax")


def reject(label, fn):
    try:
        fn()
    except AssertionError:
        print("rejected",label)
    else:
        raise AssertionError(label)


def closure(read, ins, dyn):
    for pc, addr in [(0x38e3184,0x3beb980),(0x38e31ab,0x6355830),
                     (0x38e31c2,0x6355830),(0x38e3286,0x635de30)]:
        assert dyn[got(ins[pc])] == addr
        print("GOT",hex(pc),hex(got(ins[pc])),hex(addr))
    for a, b, tail in [(0x161c3f0,0x161c422,0x161c438),(0x161c4c0,0x161c505,0x161c51f)]:
        prefix = decode(read(a,12),a)
        assert prefix[a+10].mnemonic == "jne" and prefix[a+10].operands[0].imm == b
        path = decode(read(b,tail+6-b),b)
        assert path[tail].mnemonic == "jmp" and dyn[got(path[tail])] == 0x635de30
        if b == 0x161c505:
            assert path[b].mnemonic == "and" and path[b].operands[1].imm == -2
            b += path[b].size
        assert path[b].mnemonic == "sub" and path[b].op_str == "rsi, rbx"
        assert path[b+3].mnemonic == "add" and path[b+3].op_str == "rsi, rdx"


def main():
    from io import BytesIO
    mode, node, archive = sys.argv[1:]
    assert mode in ("baseline", "joint")
    assert sha(Path(archive).read_bytes()) == CRATE
    print("RE-011 #3918", mode, NODE, CRATE, cs.__version__, elftools.__version__)
    print(subprocess.check_output(["rustc","+1.95.0","-V"], text=True).strip())
    with tempfile.TemporaryDirectory() as directory:
        data = build(Path(directory), archive, mode)
    obj = ELFFile(BytesIO(data))
    sec = obj.get_section_by_name(".text.margin")
    code = sec.data()
    print("margin", len(code), sha(code))
    src = decode(code)
    rel = relocs(obj, sec)
    with open(node, "rb") as f:
        read, ins, dyn = target(f)
        for a, b in [(0x38e328c,0x38e3297),(0x38e32aa,0x38e32c2),(0x38e33e2,0x38e33ec)]:
            chunk = read(a,b-a)
            hits = [pc for pc in src if code.startswith(chunk,pc) and pc+len(chunk) in src]
            print("exact",hex(a),len(chunk),[hex(x) for x in hits])
            assert hits == ([] if mode == "baseline" else [{0x38e328c:0xea, 0x38e32aa:0x108, 0x38e33e2:0x186}[a]])
        if mode == "baseline":
            assert not any("promotable" in name.lower() for _,_,name in rel.values())
            assert "4from17h" in rel[0xf9][2] and src[0x133].op_str == "qword ptr [rax + 0x20]"
            return
        branches(ins, src)
        closure(read, ins, dyn)
        results = compare(obj, read, ins, dyn, src, rel)
        assert list(results.values()) == ["reloc","reloc","reloc","raw","extent",
                                         "reloc","reloc","different","extent"]
        for pc in (0x139,0x16e):
            altered = bytearray(code)
            altered[pc + (0 if pc == 0x139 else 3)] ^= 1
            bad = {i.address:i for i in dis.disasm(altered,0)}
            reject(hex(pc),lambda: branches(ins,bad))
        for slot in (0x64df8c8,0x64040c0,0x64e1ac8):
            bad_dyn = dict(dyn)
            bad_dyn[slot] ^= 8
            reject(hex(slot),lambda: compare(obj,read,ins,bad_dyn,src,rel))


if __name__ == "__main__":
    main()
