# SPDX-License-Identifier: MIT
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
scratch = tempfile.TemporaryDirectory(prefix="m-action-dispatch-a-")
w = Path(scratch.name)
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
    copy_targets = dict(timed=body(0x135f42c,0x560d850,860),recording=body(0x135f3d8,0x560d4f0,860))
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
        "-Coverflow-checks=yes","-Cllvm-args=-dse-memoryssa-scanlimit=0",str(p/"display.rs")]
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

helpers = dict(erase=0x2dcd870, advance=0x23876e0, upsert=0x2dbff30,
               _Unwind_Resume=0x63f0a50, release=0x64df4a0, bcmp=0x64df9f8)
fields = set()
for r in reloc:
    name = r["symbol"].removeprefix(".text.")
    if name.startswith("_ZN7display"):
        name = name[11:].lstrip("0123456789").split("17h")[0]
    o = r["offset"]
    shown = int.from_bytes(target[o:o+4], "little", signed=True)
    dest = a + o + shown - r["addend"]
    assert r["addend"] == -4 and r["kind"] in (4, 9), r
    assert dest == helpers[name], (r, hex(dest))
    r["target_destination"] = dest
    fields |= set(range(o, o+4))
    kind = r["kind"]
    log.append(f"reloc +{o:#x} kind {kind} {name} -> {dest:#x}")

diff = [i for i,(x,y) in enumerate(zip(target,b)) if x != y]
outside = [i for i in diff if i not in fields]
log.extend([f"unplaced display {len(b)} {sha(b)}",f"raw equal {len(b)-len(diff)}/{len(b)} masks none",
            f"relocation field bytes {len(fields)}, differing bytes outside them {len(outside)}",
            "different offsets (hex) "+" ".join(f"{i:x}" for i in diff)])
assert len(diff) == 38 and not outside

def check(name, start, body_bytes, relocs, target_bytes, dests):
    taken = set()
    out = []
    for r in relocs:
        o = r["offset"]
        sym = r["symbol"].removeprefix(".text.")
        for crate in ("_ZN7display", "_ZN17display_recording"):
            if sym.startswith(crate):
                sym = sym[len(crate):].lstrip("0123456789").split("17h")[0]
        dest = start + o + 4 + int.from_bytes(target_bytes[o:o+4], "little", signed=True)
        assert r["addend"] == -4 and dest == dests[sym], (name, r, hex(dest))
        out.append(dict(offset=o, kind=r["kind"], addend=-4, symbol=r["symbol"], target_destination=dest))
        taken.update(range(o, o+4))
    raw = [i for i in range(len(target_bytes)) if body_bytes[i] != target_bytes[i]]
    assert len(body_bytes) == len(target_bytes) and not [i for i in raw if i not in taken]
    n = len(target_bytes)
    log.append(f"{name} {start:#x}: raw equal {n-len(raw)}/{n}, differing bytes outside relocation fields 0")
    return out

timed_dests = dict(helpers, erase=0x4ddd750, advance=0x5133d90, upsert=0x4dd1000)
timed_reloc = check("timed", 0x560d850, b, reloc, copy_targets["timed"], timed_dests)
src = (p/"display.rs").read_text(encoding="utf-8")
assert src.count("prefix: [u64; 2033]") == 1
rec_src = w/"display_recording.rs"
rec_src.write_text(src.replace("prefix: [u64; 2033]", "prefix: [u64; 2399]"), encoding="utf-8")
log.append("recording variant: display.rs with prefix [u64; 2399] (state field +0xb70 = 0x4af8)")
rec_obj = w/"display_recording.o"
subprocess.run(rust[:-1]+[str(rec_src),"--crate-type=bin","--emit=obj","-o",rec_obj],check=True)
with rec_obj.open("rb") as f:
    e = ELFFile(f)
    sym = e.get_section_by_name(".symtab").get_symbol_by_name("display")[0]
    rb = e.get_section(sym["st_shndx"]).data()
    assert sym["st_size"] == len(rb) == 860
    rs = e.get_section_by_name(".rela.text.display")
    syms = e.get_section(rs["sh_link"])
    rec_raw = []
    for r in rs.iter_relocations():
        y = syms.get_symbol(r["r_info_sym"])
        rec_raw.append(dict(offset=r["r_offset"],kind=r["r_info_type"],addend=r["r_addend"],
                            symbol=y.name or e.get_section(y["st_shndx"]).name))
log.append(f"unplaced recording display {len(rb)} {sha(rb)}")
rec_reloc = check("recording", 0x560d4f0, rb, rec_raw, copy_targets["recording"], timed_dests)

test = w/"test"
subprocess.run(rust+["--test","-o",test],check=True)
result = subprocess.check_output([test],text=True)
log.append(next(line for line in result.splitlines() if line.startswith("test tests::")))
row = dict(id="node115-i3924-display-core-2c76380",component="action-dispatch",
           label="unmatched same-extent candidate: Display name core, deque/tree duplicate check and ownership (0x2c76380)",
           target="node115",start=a,end=a+len(b),target_body_sha256=sha(target),
           source_kind="first-party clean-room rebuild",
           boundary_basis=("Complete .text FDE (direct callee of display wrapper 0x2392200); unplaced rustc 1.95.0 STT_FUNC built with -Copt-level=3"
                           " -Ccodegen-units=1 -Coverflow-checks=yes and LLVM option -dse-memoryssa-scanlimit=0; 10 declared relocation fields whose"
                           " #115 destinations replay.py checks (erase 0x2dcd870, tree advance 0x23876e0, upsert 0x2dbff30, _Unwind_Resume 0x63f0a50, GOT slots 0x64df4a0 release and 0x64df9f8 bcmp)"),
           source=dict(path=str(p/"display.hex"),encoding="hex",offset=0,length=len(b),body_sha256=sha(b)),
           evidence=str(p/"records.json"),
           relocations=dict(path=str(p/"records.json"),pointer=["relocations"]))
common = ("unplaced rustc 1.95.0 STT_FUNC built with -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes and LLVM option"
          " -dse-memoryssa-scanlimit=0; 10 declared relocation fields whose #115 destinations replay.py checks")
copies = []
for name, start, wrapper, router, data, path, extra in (
        ("timed", 0x560d850, "0x532ff90 and 0x5510610", "timed", b, "display.hex",
         "same compiled body as 0x2c76380; its erase, tree advance and upsert calls reach the timed CGU copies 0x4ddd750, 0x5133d90 and 0x4dd1000"),
        ("recording", 0x560d4f0, "0x532fe80 and 0x55301a0", "recording", rb, "display-recording.hex",
         "compiled from display.rs with the state prefix grown by 0xb70 bytes (names map at state+0x4af8); calls 0x4ddd750, 0x5133d90 and 0x4dd1000")):
    copies.append(dict(id=f"node115-i3924-display-core-{start:x}",component="action-dispatch",
           label=f"Display name core, deque/tree duplicate check and ownership, {router} router copy ({start:#x})",
           target="node115",start=start,end=start+860,target_body_sha256=sha(copy_targets[name]),
           source_kind="first-party clean-room rebuild",
           boundary_basis=f"Complete .text FDE called from {wrapper}; {extra}; {common}",
           source=dict(path=str(p/path),encoding="hex",offset=0,length=860,body_sha256=sha(data)),
           evidence=str(p/"records.json"),
           relocations=dict(path=str(p/"records.json"),pointer=[name,"relocations"])))
files = {"display.hex":b.hex()+"\n","display-recording.hex":rb.hex()+"\n","offline.log":"\n".join(log)+"\n",
         "records.json":json.dumps(dict(relocations=reloc,timed=dict(relocations=timed_reloc),
                                        recording=dict(relocations=rec_reloc)),indent=2)+"\n",
         "generated-candidate.json":json.dumps(dict(schema_version=1,windows=[row,*copies]),indent=2)+"\n"}
for name,data in files.items():
    if sys.argv[1:] == ["--record"]:
        (p/name).write_text(data, encoding="utf-8")
    assert (p/name).read_text(encoding="utf-8")==data,name
print(files["offline.log"],end="")
