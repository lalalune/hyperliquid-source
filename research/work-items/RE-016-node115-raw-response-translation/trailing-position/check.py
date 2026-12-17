"""Offline RE-011 forwarded response checks. Run from the repository root."""
import hashlib
from pathlib import Path
import struct
import subprocess as sp
import sys
import capstone
sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va

target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #115", digest, sys.version.split()[0], capstone.__version__)
sections, header = unwind_index(data)
_, records = eh_frame_records(data, sections)
index = {(r["start"],r["fde"]) for r in header}
bounds = {(r["start"],r["end"]) for r in records if (r["start"],r["fde"]) in index}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
for start, end in [(0x1700bd0, 0x1700d8d), (0x16ffc80, 0x16ffce6)]:
    assert (start, end) in bounds
    print("indexed FDE", hex(start), hex(end))
    for i in md.disasm(read_va(data, start, end-start), start):
        ins[i.address] = i
        if (0x1700c85 <= i.address < 0x1700cd6 or 0x1700cfc <= i.address < 0x1700d1f
                or 0x16ffc80 <= i.address < 0x16ffcbe):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)

rela = next(s for s in sections if s["name"] == ".rela.dyn")
bindings = {s:d for s,k,d in struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"]+rela["size"]]) if k == 8}
jump = ins[0x16ffcb8]
slot = jump.address + jump.size + jump.disp
assert jump.mnemonic == "jmp" and slot == 0x64e0b08 and bindings[slot] == 0x5c54800
assert bindings.get(slot+8) != bindings[slot]
print("RELATIVE", hex(slot), hex(bindings[slot]), "shifted slot rejected")
for site, op in [(0x1700d13,"call 0x16ffc80"), (0x16ffc87,"mov rdx, qword ptr [rdi + 0x28]"),
                 (0x16ffc91,"inc rdx"), (0x16ffc9c,"cmp rdx, rsi"),
                 (0x16ffc9f,"cmovae rdx, rsi"), (0x16ffca6,"call 0x5c56920")]:
    i = ins[site]
    assert i.mnemonic+" "+i.op_str == op
for name in ["RE-016-node115-raw-response-translation","RE-014-node115-json-error-position"]:
    result = sp.check_output(["python3","-B",f"research/work-items/{name}/verify.py"],text=True)
    print(name, result.strip()[:350])

mask = ins[0x1700c9f].operands[1].imm
limit = ins[0x1700cb5].operands[1].imm
code = ins[0x1700cfc].operands[1].imm
cases = []
for prefix in [b"", b"{} ", b"\r\n{}\t", "é中".encode(), b"a\n"*65]:
    for ws in [b"", b" \t\r", b"\r\n\n\t", b" "*129]:
        for b in range(256):
            if b <= limit and mask >> b & 1:
                continue
            buf = prefix+ws+bytes([b])+b"\n!"
            cursor = len(prefix)+len(ws)
            line, col = 1, 0
            for byte in buf[:cursor+1]:
                if byte == 10:
                    line, col = line+1, 0
                else:
                    col += 1
            want = f"TrailingError{code} {{ cursor: {cursor}, line: {line}, column: {col} }}"
            cases.append((f"{len(prefix)} {buf.hex()}\n", want))
print("omitting peek changes column in",len(cases),"cases")
build = "work/rpc-position"
for cmd in [["rustc","-V"],["cargo","build","--offline","--locked","--manifest-path",
            "src/node115-raw-response-translation/Cargo.toml","--target-dir",build],
            ["rustc","--edition=2024",str(Path(__file__).with_name("probe.rs").relative_to(Path.cwd())),"--extern",
             f"node115_raw_response_translation={build}/debug/libnode115_raw_response_translation.rlib",
             "-L",f"dependency={build}/debug/deps","-o",build+"/probe"]]:
    print(*cmd)
    print(sp.check_output(cmd,text=True).strip())
got = sp.check_output([build+"/probe"],input="".join(x for x,_ in cases),text=True).splitlines()
assert len(got) == len(cases)
diff = [(y,z) for (_,y),z in zip(cases,got) if y != z]
print("cases",len(got),"mismatches",len(diff),diff[:1], "last",got[-1])
assert not diff
