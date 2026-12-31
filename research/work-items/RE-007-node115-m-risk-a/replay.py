"""Offline RE-007 replacement candidate. Run from repository root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess as sp
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

assert __debug__
packet = Path("research/work-items/RE-007-node115-m-risk-a")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
start = 0x366cc80
end = 0x366ce1c
sha = lambda data: hashlib.sha256(data).hexdigest()
target = Path("artifacts/node/115/hl-node")
with target.open("rb") as f:
    assert hashlib.file_digest(f, "sha256").hexdigest() == digest
    elf = ELFFile(f)

    def read(va, size):
        f.seek(next(elf.address_offsets(va, size)))
        return f.read(size)

    # pcrel sdata4 initial location, four-byte range
    fde = 0x11ee2e4
    cie_delta, pc, size = struct.unpack("<IiI", read(fde+4, 12))
    assert fde+4-cie_delta == 0x103d604
    assert fde+8+pc == start and size == end-start
    body = read(start, size)
    assert sha(body) == "101eef740ea320c44a03f3b589dc70d3164953ae5d06c91d5dce32af0dc86767"
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    call = next(cs.disasm(read(0x447ad3a, 5), 0x447ad3a))
    assert call.mnemonic == "call" and int(call.op_str, 16) == start
    got = {a:c for a,b,c in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if b == 8}
    template = read(0x43af28, 64)
print("node", digest, "caller", hex(call.address), "FDE", hex(start), hex(end), size)
rust = ["rustc", "+1.95.0", "--edition=2021", "-Adead_code", "-O", "-C", "overflow-checks=y", str(packet/"clear.rs")]
print(sp.check_output(rust[:2]+["-V"], text=True).strip(), flush=True)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    obj = Path(tmp)/"clear.o"
    test = Path(tmp)/"tests"
    sp.run(rust+["--test", "-o", test], check=True)
    sp.run([test, "--test-threads=1"], check=True)
    sp.run(rust+["--crate-type=lib", "--emit=obj", "-o", obj], check=True)
    with obj.open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".symtab")
        sym, = syms.get_symbol_by_name("clear")
        sec = elf.get_section(sym["st_shndx"])
        built = sec.data()
        assert sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
        assert sym["st_size"] == len(built) == size
        rels = []
        for r in elf.get_section_by_name(".rela"+sec.name).iter_relocations():
            name = syms.get_symbol(r["r_info_sym"])
            off = r["r_offset"]
            assert r["r_addend"] == -4 and built[off:off+4] == bytes(4)
            dest = start+off+4+struct.unpack_from("<i", body, off)[0]
            kind = r["r_info_type"]
            if kind == 2:
                lit = elf.get_section(name["st_shndx"]).data()[name["st_value"]:][:name["st_size"]]
                assert len(lit) >= 50 and template.startswith(lit)
            rels.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=name.name, resolved=hex(dest)))
            print(hex(off), kind, name.name, hex(dest), hex(got[dest]) if kind == 9 else "direct")
assert [(r["offset"],r["kind"]) for r in rels] == [(i,9) for i in [190,212,234]]+[(251,2)]+[(i,9) for i in [262,286,326,367,400]]+[(408,4)]
mask = {i for r in rels for i in range(r["offset"], r["offset"]+4)}
def compare(data):
    assert len(data) == size
    delta = [(i,a,b) for i,(a,b) in enumerate(zip(body,data)) if a != b]
    residual = [d for d in delta if d[0] not in mask]
    assert residual == [(143,15,16),(147,119,115)]
    return delta, residual

delta, residual = compare(built)
print("raw equal", size-len(delta), "of", size, "relocation bytes", len(mask), "residual (offset,target,built)", residual)
for code in [body,built]:
    ops = list(cs.disasm(code[141:149],start+141))
    print([(i.mnemonic,i.op_str) for i in ops])
    assert len(ops)==2 and int(ops[1].op_str,16)==start+160
for i in [0,143,147,0x127,0x197,None]:
    bad = bytearray(built)
    if i is None:
        bad.pop()
    else:
        bad[i] ^= 1
    try:
        compare(bad)
    except AssertionError:
        print("rejected", i if i is not None else "truncation")
    else:
        raise ValueError("corruption accepted")
row = dict(id="node115-risk-mark-clear-366cc80", component="risk", target="node115",
           start=start, end=end, label="Mark-list clear and missing-price diagnostics (0x366cc80)",
           source_kind="first-party clean-room rebuild", target_body_sha256=sha(body),
           boundary_basis="Complete node #115 .eh_frame FDE and rustc 1.95.0 clear STT_FUNC",
           evidence=str(packet/"records.json"),
           source=dict(path=str(packet/"bodies.bin"),encoding="binary",offset=0,length=size,body_sha256=sha(built)),
           relocations=dict(path=str(packet/"records.json"),pointer=["records",0,"relocations"]))
records = dict(binary_sha256=digest, records=[dict(start=start,end=end,relocations=rels,raw_differences=delta,
    source_offset=0, source_body_sha256=sha(built))])
print("body", sha(built))
for file,data in [("bodies.bin",built),("records.json",records),("candidate.json",row)]:
    if isinstance(data,dict):
        data = (json.dumps(data,indent=2, sort_keys=True)+"\n").encode()
    assert (packet/file).read_bytes() == data
