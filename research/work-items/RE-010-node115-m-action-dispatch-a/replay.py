# SPDX-License-Identifier: MIT
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
w = Path("work/m-action-dispatch-a")
w.mkdir(exist_ok=True, parents=True)
node = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
a = 0x2c76380
md = Cs(CS_ARCH_X86, CS_MODE_64)
log = []

def decode(b, va):
    ins = list(md.disasm(b, va))
    assert sum(i.size for i in ins) == len(b)
    return {i.address: i for i in ins}

def verify_body(b):
    ins = decode(b, a)
    for offset, expected in [(0x23,"ax, 0xe2"), (0x27,"r13, 0x14"),
                             (0x31,"ax, 0xe3"), (0x35,"r13, 3"),
                             (0xb3,"ax, 0x1a2"), (0x20c,"ax, 0xe4")]:
        assert ins[a+offset].op_str == expected
    for off, dest in [(0x93,0x2dcd870),(0x293,0x23876e0),
                      (0x305,0x2dbff30),(0x357,0x63f0a50)]:
        i = ins[a+off]
        assert i.mnemonic == "call" and i.op_str == hex(dest)
    return ins

with node.open("rb") as f:
    digest = hashlib.file_digest(f,"sha256").hexdigest()
    assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    log.append("node115 " + digest)
    elf = ELFFile(f)
    d = elf.get_dwarf_info()
    s = d.eh_frame_sec
    frames = CallFrameInfo(s.stream,s.size,s.address,d.structs,True)
    text = elf.get_section_by_name(".text")
    def body(fde,start,size):
        h = frames._parse_entry_at(fde-s.address).header
        assert (h.initial_location,h.address_range) == (start,size)
        assert 0 <= start-text["sh_addr"] <= text["sh_size"]-size
        f.seek(text["sh_offset"]+start-text["sh_addr"])
        b = f.read(size)
        log.append(f"FDE {fde:#x} {start:#x}+{size} {sha(b)}")
        return b
    caller = decode(body(0xd04560,0x2392200,264),0x2392200)[0x239228d]
    assert (caller.mnemonic,caller.op_str) == ("call",hex(a))
    target = body(0x118e130,a,860)
    ins = verify_body(target)
    log.extend(f"{i.address:#x} {i.mnemonic} {i.op_str}" for i in [caller,*ins.values()]
               if i.mnemonic == "call")
    for offset in (0x2a,0x94,0x20e):
        corrupt = bytearray(target)
        corrupt[offset] ^= 1
        try:
            verify_body(bytes(corrupt))
        except AssertionError:
            log.append(f"rejected target bit flip +{offset:#x}")
        else:
            raise ValueError("missed mutation")

rust = ["rustc","+1.95.0","--edition=2024","-Ccodegen-units=1","-Copt-level=3",
        "-Coverflow-checks=yes","-Cllvm-args=-dse-memoryssa-scanlimit=0",
        "-Cllvm-args=-simplifycfg-branch-fold-threshold=0",str(p/"display.rs")]
obj = w/"display.o"
subprocess.run(rust+["--crate-type=bin","--emit=obj","-o",obj],check=True)
with obj.open("rb") as f:
    e = ELFFile(f)
    sym = e.get_section_by_name(".symtab").get_symbol_by_name("display")[0]
    sec = e.get_section(sym["st_shndx"])
    b = sec.data()
    assert sec.name == ".text.display" and sym["st_info"]["type"] == "STT_FUNC"
    assert sym["st_value"] == 0 and sym["st_size"] == len(b) == len(target)
    decode(b,a)
    rs = e.get_section_by_name(".rela.text.display")
    syms = e.get_section(rs["sh_link"])
    reloc = []
    for r in rs.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        reloc.append(dict(offset=r["r_offset"],kind=r["r_info_type"],addend=r["r_addend"],
                          symbol=sym.name or e.get_section(sym["st_shndx"]).name))
    assert len(reloc) == 10

diff = [i for i,(x,y) in enumerate(zip(target,b)) if x != y]
log.extend([f"unplaced display {len(b)} {sha(b)}",f"raw equal {len(b)-len(diff)}/{len(b)} masks none",
            "different offsets (hex) "+" ".join(f"{i:x}" for i in diff)])
assert len(diff)==76
test = w/"test"
subprocess.run(rust+["--test","-o",test],check=True)
result = subprocess.check_output([test],text=True)
log.append(next(line for line in result.splitlines() if line.startswith("test tests::")))
row = dict(id="node115-i3924-display-core-2c76380",component="action-dispatch",
           label="Display name core, deque/tree duplicate check and ownership (0x2c76380)",
           target="node115",start=a,end=a+len(b),target_body_sha256=sha(target),
           source_kind="first-party clean-room rebuild",
           boundary_basis="Complete .text FDE and rustc 1.95.0 STT_FUNC, unplaced",
           source=dict(path=str(p/"display.hex"),encoding="hex",offset=0,length=len(b),body_sha256=sha(b)),
           evidence=str(p/"records.json"),
           relocations=dict(path=str(p/"records.json"),pointer=["relocations"]))
files = {"display.hex":b.hex()+"\n","offline.log":"\n".join(log)+"\n",
         "records.json":json.dumps(dict(relocations=reloc),indent=2)+"\n",
         "candidate.json":json.dumps(dict(schema_version=1,windows=[row]),indent=2)+"\n"}
for name,data in files.items():
    if sys.argv[1:] == ["--record"]:
        (p/name).write_text(data)
    assert (p/name).read_text()==data,name
print(files["offline.log"],end="")
