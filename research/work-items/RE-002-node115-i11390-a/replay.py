"""Run at repository root with Python assertions enabled."""
import csv
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
node = Path("artifacts/node/115/hl-node")
start = 0x4c2b990
slot, writer, free = 0x64df4a0, 0x4c321d0, 0x635de30
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()
with node.open("rb") as f:
    assert hashlib.file_digest(f, "sha256").hexdigest() == digest
    elf = ELFFile(f)
    section = elf.get_section_by_name(".text")
    code, base = section.data(), section["sh_addr"]
    rel = elf.get_section_by_name(".rela.dyn")
    assert rel["sh_entsize"] == 24
    assert [(kind, dest) for addr, kind, dest in struct.iter_unpack("<QQq", rel.data())
            if addr == slot] == [(8, free)]
print("node115", digest)

def read(va, n):
    assert base <= va <= base + len(code) - n
    return code[va-base:va-base+n]

with open("work/index/node-115-fde.tsv") as f:
    bounds = {int(r["start_va"], 16): int(r["end_va"], 16)
              for r in csv.DictReader(f, delimiter="\t") if r["section"] == ".text"}
for va, n, h in [
    (start, 57, "bd7843b8b67d6b55acace0c04d9fe06e04e3ca2e978b9e9fb339ed37c98bca27"),
    (writer, 360, "2039b3466ceee187bd0ec38f6ef5e1e07b3141a03f81dc01321be8a7d4b6a51f"),
    (free, 165, "714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61")]:
    assert bounds[va] == va+n and sha(read(va, n)) == h
    print("FDE", hex(va), n, h)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
for site in [0x4c2f4f8, 0x4caf142]:
    ins = next(md.disasm(read(site, 5), site))
    assert ins.mnemonic == "call" and ins.operands[0].imm == start
    print(hex(site), ins.mnemonic, ins.op_str)
target = read(start, 57)
for ins in md.disasm(target, start):
    print(f"{ins.address:x} {ins.bytes.hex():20} {ins.mnemonic} {ins.op_str}".rstrip())
assert ins.address + ins.size == start+57

with tempfile.TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp)/"probe.o"
    subprocess.run(["rustc", "+1.95.0", "--crate-type", "lib", "--emit=obj",
                    "-O", packet/"probe.rs", "-o", out], check=True)
    with out.open("rb") as f:
        obj = ELFFile(f)
        symtab = obj.get_section_by_name(".symtab")
        fn, = symtab.get_symbol_by_name("cleanup")
        sec = obj.get_section(fn["st_shndx"])
        body = sec.data()
        assert fn["st_value"] == 0 and fn["st_size"] == len(body) == 57
        relocs = []
        for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
            s = symtab.get_symbol(r["r_info_sym"])
            name = s.name or obj.get_section(s["st_shndx"]).name
            relocs.append(dict(offset=r["r_offset"], kind=r["r_info_type"],
                               width=4, addend=r["r_addend"], symbol=name))
assert [(r["offset"], r["kind"], r["addend"]) for r in relocs] == [(40,9,-4),(53,4,-4)]
assert relocs[0]["symbol"] == "_rjem_sdallocx" and "6finish17h" in relocs[1]["symbol"]
print("object", body.hex())
placed = bytearray(body)
fields = set()
for r, dest in zip(relocs, [slot, writer]):
    i = r["offset"]
    assert body[i:i+4] == bytes(4)
    fields.update(range(i,i+4))
    struct.pack_into("<i", placed, i, dest+r["addend"]-(start+i))
    print(r, "=>", hex(dest))
print("RELATIVE", hex(slot), "=>", hex(free))

def mismatches(b):
    return [i for i in range(57) if i not in fields and b[i] != body[i]]

prior = Path("research/work-items/RE-012-i3911-writer-iterator-cleanup/bodies.bin").read_bytes()[333:390]
assert sha(prior) == "ca424033c407b475ea8b7550e0318cb4c71459f651dba27f9e99cceb80bb3117"
assert mismatches(prior) == [6,17] and not mismatches(target) and placed == target
print("old differences", mismatches(prior), "raw equal", sum(a==b for a,b in zip(body,target)),
      "of 57, outside fields 49/49, placed 57/57")
for i in range(57):
    changed = bytearray(target)
    changed[i] ^= 1
    assert bool(mismatches(changed)) == (i not in fields)
    assert changed != placed
print("one-bit changes rejected: 49 by object comparison, 8 more by placement")
record = dict(target_sha256=digest, relocations=relocs)
row = dict(id="node115-writer-iterator-cleanup-4c2b990", target="node115",
           component="transport", dependency="rust-core", start=start, end=start+57,
           label="Writer cleanup model with cold active branch, original type unknown",
           source_kind="rustc 1.95.0 optimized unplaced compiler section",
           boundary_basis="Complete FDE and cleanup symbol with checked destinations",
           target_body_sha256=sha(target), evidence=str(packet/"records.json"),
           source=dict(path=str(packet/"body.bin"), encoding="binary", offset=0,
                       length=57, body_sha256=sha(body)),
           relocations=dict(path=str(packet/"records.json"), pointer=["relocations"]))
assert (packet/"body.bin").read_bytes() == body
assert json.loads((packet/"records.json").read_text(encoding="utf-8")) == record
assert json.loads((packet/"candidate.json").read_text(encoding="utf-8")) == {"windows":[row]}
