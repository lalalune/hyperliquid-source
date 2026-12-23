"""Offline #115 matchit push comparison. Run from repository root."""
import hashlib
import io
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")

NODE = Path("artifacts/node/115/hl-node")
PUSH = 0x4755340
AT = 0x14658a0
SLOT = 0x64dfd28
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def pinned(path, expected):
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert digest == expected
    print(path.name, digest)
    return data


def build(archive):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(tmp, filter="data")
        source = Path(tmp) / "matchit-0.7.3/src"
        tree = (source / "tree.rs").read_text().splitlines()
        assert [n for n, line in enumerate(tree, 1) if "params.push(" in line] == [423, 448, 493]
        assert "arr[*len] = param" in (source / "params.rs").read_text().splitlines()[135]
        cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-name", "matchit",
               "--crate-type", "lib", "-O", "--emit=obj", "matchit-0.7.3/src/lib.rs",
               "-o", "reference.o"]
        print(*cmd)
        subprocess.run(cmd, cwd=tmp, check=True)
        obj = ELFFile(io.BytesIO((Path(tmp) / "reference.o").read_bytes()))
        section, = [s for s in obj.iter_sections() if s.name.startswith(".text.")
                    and "7matchit6params6Params4push17" in s.name]
        rel = obj.get_section_by_name(".rela" + section.name)
        symbols = obj.get_section(rel["sh_link"])
        rows = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                 symbols.get_symbol(r["r_info_sym"]).name or
                 obj.get_section(symbols.get_symbol(r["r_info_sym"])["st_shndx"]).name)
                for r in rel.iter_relocations()]
        assert [(o, t, a) for o, t, a, _ in rows] == [
            (0x12a, 9, -4), (0x147, 4, -4), (0x14f, 4, -4),
            (0x177, 2, -4), (0x185, 9, -4)]
        for row, name in zip(rows, ["grow_one", "drain_to_vec", "drop_in_place",
                                   ".data.rel.ro", "panic_bounds_check"]):
            assert name in row[3]
            print("object relocation", hex(row[0]), row[1], name)
        return section.data()


def decode(data, base):
    ins = {i.address - base: i for i in md.disasm(data, base)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def rip(i):
    return i.address + i.size + i.disp


def compare(src, dst):
    assert len(src) == 393 and len(dst) == 391
    s, t = decode(src, 0), decode(dst, PUSH)
    # Whole streams except the explicitly checked branch encodings and rel32 fields.
    blocks = [(0, 0, 0xf0), (0x11e, 0xf2, 19), (0xf2, 0x105, 44),
              (0x133, 0x131, 86)]
    fields = {0x3d, 0x43, 0x12a, 0x147, 0x14f, 0x177, 0x185}
    same = 0
    for a, b, n in blocks:
        assert a in s and b in t
        for k in range(n):
            if not any(f <= a+k < f+4 for f in fields):
                assert src[a+k] == dst[b+k], hex(a+k)
                same += 1
    assert same == 361
    for ins, base, edges in [
        (s, 0, [(0x3b, "je", 0x133), (0x41, "jae", 0x174),
                (0xf0, "je", 0x11e), (0x131, "jmp", 0xf2)]),
        (t, PUSH, [(0x3b, "je", 0x131), (0x41, "jae", 0x172),
                   (0xf0, "jne", 0x105)])]:
        for off, op, dest in edges:
            i = ins[off]
            assert i.mnemonic == op and i.operands[0].imm == base+dest and dest in ins
    assert s[0xf0].size == s[0x131].size == t[0xf0].size == 2
    assert [rip(t[0xfc]), t[0x144].operands[0].imm, t[0x14c].operands[0].imm,
            rip(t[0x172]), rip(t[0x181])] == [
                0x64eaff8, 0x4755110, 0x4754fe0, 0x64959f8, 0x64df620]
    return len(s), len(t), same


def main():
    print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    raw = pinned(NODE, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    src = build(pinned(Path(sys.argv[1]),
                       "0e7465ac9959cc2b1404e8e2367b43684a6d13790fe23056cc8c6c5a6b7bcb94"))
    elf = ELFFile(io.BytesIO(raw))
    text = elf.get_section_by_name(".text")
    ro = elf.get_section_by_name(".rodata")
    data = elf.get_section_by_name(".data.rel.ro")

    def read(sec, va, size):
        off = va - sec["sh_addr"]
        assert 0 <= off <= sec["sh_size"] - size
        start = sec["sh_offset"] + off
        return raw[start:start+size]

    fdes = {}
    with subprocess.Popen(["readelf", "-wf", NODE], stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if b" FDE " in line and b" pc=" in line:
                lo, hi = (int(x, 16) for x in line.split(b" pc=")[1].split()[0].split(b".."))
                if lo in (AT, PUSH):
                    fdes[lo] = hi
        assert proc.wait() == 0
    assert fdes == {AT: 0x14662e3, PUSH: 0x47554c7}
    rel = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if t == 8}
    for slot, dest in [(SLOT, PUSH), (0x64eaff8, 0x4754090), (0x64df620, 0x1680cbf)]:
        assert rel[slot] == dest
        print("RELATIVE", hex(slot), "->", hex(dest))
    paths = {ro["sh_addr"] + m.start(): m.group() for m in re.finditer(
        rb"/home/ubuntu/hl/code_Mainnet/z_vendor/matchit/src/\w+\.rs", ro.data())}
    loc = {}
    for addr, va in rel.items():
        if va in paths:
            length, line, col = struct.unpack("<QII", read(data, addr+8, 16))
            assert length == len(paths[va])
            loc[addr] = (paths[va].split(b"/")[-1].decode(), line, col)
    print("locations", len(loc), "first vendor offset", hex(min(paths)+29))
    assert len(loc) == 57 and min(paths)+29 == 0x4334fa
    assert loc[0x64959f8] == ("params.rs", 136, 17)
    caller = decode(read(text, AT, fdes[AT]-AT), AT)
    calls, refs = [], []
    for i in caller.values():
        if not any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                   for o in i.operands):
            continue
        if i.mnemonic == "call" and rip(i) == SLOT:
            calls.append(i.address)
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
        if rip(i) in loc:
            refs.append(loc[rip(i)])
            print(hex(i.address), hex(rip(i)), *refs[-1])
    assert calls == [0x1465b16, 0x1465d74, 0x14660c6]
    assert sorted(n for file, n, _ in refs if file == "tree.rs") == [
        375, 382, 404, 423, 448, 493, 500, 526]
    dst = read(text, PUSH, fdes[PUSH]-PUSH)
    print("FDEs", [(hex(k), hex(v)) for k, v in sorted(fdes.items())])
    print("push sha256", hashlib.sha256(dst).hexdigest())
    print("source/target instructions, equal mapped bytes", *compare(src, dst))
    for off in (0x3a, 0xf0, 0xfe):
        bad = bytearray(dst)
        bad[off] ^= 1
        try:
            compare(src, bytes(bad))
        except AssertionError:
            print("rejected target bit flip", hex(PUSH+off))
        else:
            raise ValueError("corruption accepted")


if __name__ == "__main__":
    main()
