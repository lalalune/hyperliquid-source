"""Offline rustc object vs two #115 publication FDEs. Run from repository root."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("verification needs assertions")
packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
src = packet / "publish.rs"
rust = ["rustc", "+1.95.0", "--edition=2024", "-Awarnings"]
flags = ["-Coverflow-checks=yes", "-Copt-level=3", "-Ccodegen-units=16",
         "-Clto=thin", "-Cllvm-args=-import-instr-limit=70", "--emit=obj"]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-009 #3923 node #115", digest, "capstone", cs.__version__)
elf = ELFFile(BytesIO(data))
section = elf.get_section_by_name(".text")
code = section.data()
extents = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}


def body(addr):
    pos = addr - section["sh_addr"]
    assert 0 <= pos < len(code)
    return code[pos:pos + extents[addr] - addr]


def decode(addr, buf):
    ins = list(md.disasm(buf, addr))
    assert ins[-1].address + ins[-1].size == addr + len(buf)
    return ins


def build(out):
    subprocess.run(rust + flags + ["--out-dir", out, src], check=True)
    matches = []
    for obj in Path(out).glob("*.o"):
        binary = ELFFile(BytesIO(obj.read_bytes()))
        text = binary.get_section_by_name(".text.publish")
        if text is None:
            continue
        rel = binary.get_section_by_name(".rela.text.publish")
        symbols = binary.get_section(rel["sh_link"])
        fields = {}
        for r in rel.iter_relocations():
            sym = symbols.get_symbol(r["r_info_sym"])
            name = sym.name or binary.get_section(sym["st_shndx"]).name
            assert r["r_addend"] == -4
            assert r["r_info_type"] == (9 if name == "sdallocx" else 4)
            fields[r["r_offset"]] = name
        matches.append((text.data(), fields))
    result, = matches
    return result


def compare(base, buf, obj, fields, edges):
    assert len(buf) == len(obj) == 1868
    ins = decode(base, buf)
    starts = {i.address for i in ins}
    calls = [i for i in ins if i.mnemonic == "call"]
    assert len(fields) == len(calls) == len(edges)
    mask = set()
    for i, (token, dest) in zip(calls, edges):
        off = i.address - base + i.size - 4
        assert token in fields[off]
        if i.operands[0].type == cs.CS_OP_IMM:
            assert i.imm_size == 4 and i.operands[0].imm == dest, "direct destination"
            assert dest in extents or dest == 0x63f0a50
        else:
            assert i.operands[0].mem.base == cs.x86.X86_REG_RIP and i.disp_size == 4
            assert i.address + i.size + i.disp == dest
        mask.update(range(off, off + 4))
    assert len(mask) == 220
    diffs = [j for j, (a, b) in enumerate(zip(buf, obj)) if a != b]
    assert set(diffs) <= mask, "non-relocation mismatch"
    jumps = [i for i in ins if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts for i in jumps)
    print(hex(base), "end", hex(extents[base]), "target", sha256(buf).hexdigest(),
          "insns", len(ins), "internal branches", len(jumps), "raw equal", len(buf)-len(diffs),
          "nonreloc equal 1648/1648")
    print("raw difference offsets", " ".join("%x" % j for j in diffs))
    for i in ins:
        if i.address - base in (0x18, 0x21, 0x25) or i in [calls[k] for k in (1, 8, 50, 51, 52, 53, 54)]:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    print("call bindings", [(token, hex(dst), n) for (token, dst), n in Counter(edges).items()])


def replay():
    rela = elf.get_section_by_name(".rela.dyn").data()
    assert struct.pack("<QQq", 0x64df4a0, 8, 0x635de30) in rela
    assert "_Unwind_Resume@plt" in subprocess.check_output(
        ["objdump", "-d", "--start-address=0x63f0a50", "--stop-address=0x63f0a60",
         "artifacts/node/115/hl-node"], text=True)
    print("sdallocx slot 0x64df4a0 RELATIVE 0x635de30; unwind PLT 0x63f0a50")
    with tempfile.TemporaryDirectory(dir="work") as out:
        obj, fields = build(out)
        print("publish object section", sha256(obj).hexdigest(), len(obj), "bytes")
        print("object hex", obj.hex())
        for base, insert, step, split in [(0x5a03fa0, 0x4dd45c0, 0x4e2a530, 0x4de5ad0),
                                          (0x5a046f0, 0x4dce8b0, 0x4e2a4e0, 0x4de4a60)]:
            for caller in (0x5a07ec0, 0x5a08720):
                site, = [i for i in decode(caller, body(caller)) if i.mnemonic == "call"
                         and i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm == base]
                print("xref", hex(caller), hex(site.address), site.bytes.hex(), site.op_str)
            edges = ([("6insert17h", insert)] + [("btree..map..Iter$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..double_ended..DoubleEndedIterator$GT$9next_back", 0x514dc20)] * 7
                     + [("publish..map..Iter$LT$K$C$V$GT$$GT$9next_back", step)] * 43
                     + [("9split_off17h", split), ("BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", 0x5248d30),
                        ("sdallocx", 0x64df4a0), ("_Unwind_Resume", 0x63f0a50)])
            buf = body(base)
            compare(base, buf, obj, fields, edges)
            for offset, reason in [(0x24, "non-relocation mismatch"), (0x19, "direct destination")]:
                bad = bytearray(buf)
                bad[offset] ^= 1
                try:
                    compare(base, bytes(bad), obj, fields, edges)
                except AssertionError as err:
                    assert str(err) == reason
                    print("rejected XOR 1", hex(base + offset), reason)
                else:
                    raise AssertionError("accepted corruption")
        test = Path(out) / "tests"
        subprocess.run(rust + ["--test", "-O", src, "-o", test], check=True)
        print(subprocess.check_output([test, "--test-threads=1"], text=True).split("finished in")[0].rstrip())


print(subprocess.check_output(rust[:2] + ["-V"], text=True).strip())
print(*rust, *flags, "--out-dir <work/temp>", src)
replay()
