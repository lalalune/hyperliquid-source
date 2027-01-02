# SPDX-License-Identifier: MIT
"""RE-001 #3906. Static Rust object and node #115 comparison."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


if not __debug__:
    raise SystemExit("assertions required")
here = Path(__file__).resolve().parent
root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(data, start):
    ins = list(md.disasm(data, start))
    assert sum(i.size for i in ins) == len(data)
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def edge(at, dest):
    i = decode(read(at - 4096, 5), at)[0]
    assert i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM
    assert i.operands[0].imm == dest
    show(i)


def body(start, end, rec):
    size, back, delta, length = struct.unpack("<IIiI", read(rec, 16))
    cie = rec + 4 - back
    assert size == 80 and read(cie+8, 6) == b"\x01zPLR\0" and read(cie+24, 1) == b"\x1b"
    assert (rec+8+delta, length) == (start, end-start)
    data = read(start-4096, length)
    print(f"FDE {rec:x} VA {start:x}..{end:x}", length, hashlib.sha256(data).hexdigest())
    return decode(data, start)


def profile(ins):
    # Key tag comparison to next call. Include the speculative pre-branch load.
    k, = [j for j,i in enumerate(ins) if i.mnemonic == "cmp"
          and i.op_str.startswith("byte ptr [rsp") and i.op_str.endswith(", 9")]
    assert ins[k-1].mnemonic == "call"
    base = ins[k].operands[0].mem.disp
    v = next(j for j in range(k+1,len(ins)) if ins[j].mnemonic == "call")
    block = ins[k:v]
    for i in ins[k-1:v+4]:
        show(i)
    loads = [i for i in block if i.mnemonic == "movzx"]
    assert len(loads) == 12
    assert _strict_all(i.operands[1].size == 1 and i.reg_name(i.operands[1].mem.base) == 'rsp'
               for i in loads)
    order = [i.operands[1].mem.disp-base-1 for i in loads]
    assert sorted(order) == list(range(12))
    assert any(i.mnemonic == "mov" and i.op_str.endswith(f"qword ptr [rsp + {base+13:#x}]")
               for i in block)
    j, = [j for j,i in enumerate(block) if i.mnemonic == "jne"]
    run = block[j+1:j+11]
    data = b"".join(i.bytes for i in run)
    test = ins[v+1]
    if test.mnemonic == "cmp":
        assert test.operands[1].imm == 1 and ins[v+2].mnemonic == "je"
        gate = (test.operands[0],1)
    else:
        assert test.mnemonic == "mov" and ins[v+2].mnemonic == "test"
        reg = test.operands[0].reg
        assert all(o.reg == reg for o in ins[v+2].operands) and ins[v+3].mnemonic == "je"
        gate = (test.operands[1],0)
    op, flag = gate
    assert op.size == 4 and test.reg_name(op.mem.base) == "rsp"
    cap, = [i for i in ins[:k] if i.mnemonic == "cmp" and i.operands[1].type == cs.CS_OP_IMM
            and i.operands[1].imm in (0x38e3,0x4924)]
    show(cap)
    signature = (cap.operands[1].imm, op.mem.disp-base, flag, order)
    print("hint, error offset, sentinel, scalar indices", signature)
    print("first ten fallthrough instructions", hex(run[0].address), data.hex())
    return signature, data, [bytes(i.bytes) for i in loads]


def compile_case(tmp, evm):
    cmd = ["rustc","--target","x86_64-unknown-linux-gnu","--crate-type=lib","--emit=obj",
           "-Copt-level=3","-Coverflow-checks=yes","-Ccodegen-units=1","reader.rs","-o","reader.o"]
    if evm:
        cmd += ["--cfg","evm"]
    print(" ".join(cmd))
    subprocess.run(cmd, cwd=tmp, check=True)
    with (tmp/"reader.o").open("rb") as f:
        elf = ELFFile(f)
        data = elf.get_section_by_name(".text.reader").data()
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name("reader")
        assert sym["st_size"] == len(data) and sym["st_value"] == 0
        layout = struct.unpack("<6Q",elf.get_section_by_name(".rodata.LAYOUT").data())
        assert layout == ((56,24,32,40,32,32) if evm else (72,24,48,48,32,32))
        print("layout", layout, "extent", len(data), "sha256", hashlib.sha256(data).hexdigest())
        result = profile(decode(data,0))
        if not evm:
            assert data[0x21e:0x24b] == result[1]
            rel = elf.get_section_by_name(".rela.text.reader")
            assert rel["sh_info"] == sym["st_shndx"]
            for r in rel.iter_relocations():
                assert r["r_info_type"] in (2,4,9)
                assert r["r_offset"]+4 <= 0x21e or r["r_offset"] >= 0x24b
            print("reader relocations",rel.num_relocations(),"in run 0")
        assert result[0][0] == 1048576 // layout[0]
        return result


def compare(label, built, target):
    a,b,c = built
    x,y,z = target
    print(label, "signature", a == x, "exact scalar instructions", sum(i==j for i,j in zip(c,z)),
          "/12", "ten instructions identical", b == y)
    return a == x, b == y


print("RE-001 #3906 node115",sha,"capstone",cs.__version__,"pyelftools",elftools.__version__)
version = subprocess.check_output(["rustc","-V"],text=True).strip()
assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
print(version)
with (root/"artifacts/node/115/hl-node").open("rb") as f:
    assert hashlib.file_digest(f,"sha256").hexdigest() == sha
    text = ELFFile(f).get_section_by_name(".text")
    assert text["sh_addr"]-text["sh_offset"] == 4096

    def read(offset,n):
        f.seek(offset)
        return f.read(n)

    for at,dest in [(0x4bffd45,0x596c600),(0x4bffdf3,0x59caea0),(0x59caf72,0x4bc8ec0),
                    (0x4bc93f2,0x4973dc0),(0x59cb076,0x4dbdc20),(0x596c7a8,0x479cce0),
                    (0x596c82f,0x4973dc0),(0x596c960,0x4dbdc20),(0x4974004,0x4bc4210),
                    (0x497405e,0x4799e70),(0x49740a3,0x4799e70),(0x49740e9,0x47948b0),
                    (0x4aba025,0x5973d20),(0x4aba0d3,0x59b85c0),(0x59b869b,0x491d0d0),
                    (0x491d5b9,0x4ba2ce0),(0x59b87c5,0x4dbcd40),(0x5973ebf,0x479cce0),
                    (0x5973f61,0x4ba2ce0),(0x59740ab,0x4dbcd40)]:
        edge(at,dest)
    for at,name in [(0x596c7a1,b"User"),(0x4974057,b"Time"),(0x497409c,b"Time"),
                    (0x49740e2,b"Ntli")]:
        i, = decode(read(at-4096,7),at)
        assert i.mnemonic == "lea" and i.op_str.startswith("rdx, [rip")
        assert read(at+7+i.disp,len(name)) == name
        show(i)
        print(name)
    vault = profile(body(0x596c600,0x596caf5,0x1391e2c))
    sibling = profile(body(0x5973d20,0x5974265,0x1392954))
    assert read(0x596c7c1-4096,45) == vault[1]
    for at,n in [(0x49740b6,0x12),(0x4974c95,0x22),(0x596c750,0x11),
                 (0x596c6ac,9),(0x596c6e2,5),(0x5973e13,15)]:

        for i in decode(read(at-4096,n),at):
            show(i)

with tempfile.TemporaryDirectory() as directory:
    tmp = Path(directory)
    (tmp/"reader.rs").write_bytes((here/"reader.rs").read_bytes())
    for name,path,begin in [
        ("marker","src/node115-db/vendor/rmp-0.8.14/src/marker.rs","#[repr(u8)]"),
        ("err","src/node-runtime/vendor/rmp-serde-1.3.0/src/decode.rs","pub enum Error {")]:
        src = (root/path).read_text()
        part = src[src.index(begin):].split("\n}",1)[0]+"\n}\n"
        print(path,hashlib.sha256(part.encode()).hexdigest())
        (tmp/name).write_text(part)
    print("BASELINE")
    old = compile_case(tmp,True)
    assert compare("EVM vs focus", old,vault) == (False,False)
    assert compare("EVM vs sibling", old,sibling)[0]
    assert not any(a == b for a,b in zip(old[2],vault[2]))
    print("CANDIDATE")
    new = compile_case(tmp,False)
    assert compare("vault vs focus",new,vault) == (True,True)
    assert [idx for idx,a,b in zip(new[0][3],new[2],vault[2]) if a != b] == [1,0,7]
    assert len(new[1]) == 45
    assert vault[0][:3] == (14563,36,0) and sibling[0][:3] == (18724,0,1)
    assert not compare("vault vs sibling",new,sibling)[0]
    # Control the key order independently of the tag and capacity.
    order = list(new[0][3])
    order[6:8] = reversed(order[6:8])
    assert not compare("swapped key indices", ((*new[0][:3],order),new[1],new[2]),vault)[0]
    for i in range(45):
        bad = bytearray(new[1])
        bad[i] ^= 1
        assert bad != vault[1]
    print("45 single-byte mutations rejected by raw equality")
