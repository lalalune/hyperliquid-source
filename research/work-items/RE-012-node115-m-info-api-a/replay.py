# SPDX-License-Identifier: MIT
import hashlib, subprocess, tempfile, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM

assert sys.flags.optimize == 0
here = Path(__file__).parent
node = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
with node.open("rb") as f:
    digest = hashlib.file_digest(f, "sha256").hexdigest()
    assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    elf = ELFFile(f)
    text = elf.get_section_by_name(".text")
    def read(a, n):
        f.seek(text["sh_offset"] + a - text["sh_addr"])
        return f.read(n)
    start = 0x2b7c650
    target = read(start, 262)
    caller = read(0x2a4f580, 1739)
    slots = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_offset"] in (0x64df480, 0x64df498) and r["r_info_type"] == 8}
    assert slots == {0x64df480:0x6355830, 0x64df498:0x141e264}
print("node", digest)
with open("work/index/node-115-fde.tsv") as f:
    bounds = [(a,b) for line in f if line.startswith("0x")
              for a,b in [tuple(int(i,16) for i in line.split()[:2])]
              if a < start+262 and b > start or a == 0x2a4f580]
assert bounds == [(0x2a4f580,0x2a4fc4b),(start,start+262)]
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
def decode(data, va):
    seq = list(md.disasm(data,va))
    assert sum(i.size for i in seq) == len(data)
    return seq

refs = [i.address for i in decode(caller,0x2a4f580) if i.mnemonic=="call"
        and i.operands[0].type==CS_OP_IMM and i.operands[0].imm==start]
assert refs == [0x2a4f6d1,0x2a4f80c]
print("caller sites", *map(hex,refs))
roles = {0x4716a30:"get",0x64df498:"fail",0x64df480:"malloc",
         0x294a930:"fold",0x23124e0:"cleanup",0x63f0a50:"_Unwind_Resume"}

def paths(data, rel=None, verbose=False):
    va = start if rel is None else 0
    seq = decode(data,va)
    ins = {i.address:i for i in seq}
    calls = {}
    for i in seq:
        if i.mnemonic != "call":
            continue
        if rel is None:
            op = i.operands[0]
            addr = op.imm if op.type==CS_OP_IMM else i.address+i.size+op.mem.disp
            assert addr in roles
            role = roles[addr]
        else:
            sym,kind,addend = rel[i.address+i.size-4]
            role, = [r for r in roles.values() if r in sym]
            assert kind == (9 if i.size==6 else 4) and addend==-4
            addr = sym
        calls[i.address] = role
        if verbose:
            print(hex(i.address),role,hex(addr) if isinstance(addr,int) else addr)
    assert len(calls)==7
    for part in ("[rsi + 0x46a8]", "0x7ffffffffffffff8", ", 0x38", "[rsp + 0x30]"):
        assert any(part in i.op_str for i in seq)
    assert any(i.mnemonic=="shl" and i.op_str.endswith(", 6") for i in seq)
    result = []
    visited = set()
    def walk(pc, events):
        while True:
            assert pc in ins and len(events)<15
            visited.add(pc)
            i = ins[pc]
            pc += i.size
            if i.mnemonic=="call":
                role = calls[i.address]
                events += (role,)
                if role in ("fail","_Unwind_Resume"):
                    break
            elif i.mnemonic=="ret":
                events += ("return",)
                break
            elif i.mnemonic=="jmp":
                assert i.operands[0].imm>i.address
                pc = i.operands[0].imm
            elif i.mnemonic.startswith("j"):
                yes,no = {"je":("eq","ne"),"jne":("ne","eq"),
                          "ja":("above","bounded"),"jbe":("bounded","above")}[i.mnemonic]
                walk(i.operands[0].imm,events+(yes,))
                events += (no,)
        result.append(events)
    walk(va,())
    walk(min(set(ins)-visited),("landing",))
    assert visited==set(ins)
    return sorted(result)

expected = paths(target,verbose=True)
assert len(expected)==6
for path in expected:
    print(*path)
def build(d):
    flags = ["rustc","+1.95.0","-O","--edition=2015",str(here/"reader.rs")]
    subprocess.run(flags+["--crate-type=lib","--emit=obj","-o",str(d/"reader.o")],check=True)
    with (d/"reader.o").open("rb") as f:
        obj = ELFFile(f)
        syms = obj.get_section_by_name(".symtab")
        sym, = syms.get_symbol_by_name("reader")
        body = obj.get_section(sym["st_shndx"]).data()
        assert sym["st_info"]["type"]=="STT_FUNC" and sym["st_size"]==len(body)==263
        rel = {}
        for r in obj.get_section_by_name(".rela.text.reader").iter_relocations():
            s = syms.get_symbol(r["r_info_sym"])
            name = s.name or obj.get_section(s["st_shndx"]).name
            rel[r["r_offset"]] = (name,r["r_info_type"],r["r_addend"])
        assert len(rel)==7
    return body,rel

with tempfile.TemporaryDirectory(dir="work") as tmp:
    d = Path(tmp)
    body,rel = build(d)
    assert (body,rel)==build(d)
    assert body==(here/"reader.bin").read_bytes()
    assert paths(body,rel,True)==expected
    for name,data in (("target",target),("object",body)):
        print(name,len(data),sha(data),data.hex())
    for offset in (0x20,0x18+1, target.index(bytes.fromhex("a8460000")),
                   0x3a):
        damaged = bytearray(target)
        damaged[offset] ^= 1
        try:
            assert paths(bytes(damaged))==expected
        except AssertionError:
            print("rejected target flip",hex(offset))
        else:
            raise AssertionError(offset)
    for old,new in [("",""),("0x46a8","0x46a0"),("written = 0","written = 1"),
                    ("fail(8, bytes)","fail(4, bytes)")]:
        src = (here/"reader.rs").read_text(encoding="utf-8")
        assert old in src
        (d/"fixture.rs").write_text(src.replace(old,new,1), encoding="utf-8")
        subprocess.run(["rustc","+1.95.0","-O","--test",str(d/"fixture.rs"),"-o",str(d/"test")],check=True)
        run = subprocess.run([str(d/"test"),"--test-threads=1"],capture_output=True,text=True)
        assert run.returncode==(101 if old else 0), run.stderr
        print(old or "baseline",*[l for l in run.stdout.splitlines() if l.startswith("test seams")],sep="\n")
