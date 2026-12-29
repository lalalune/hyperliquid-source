"""MIT. Run at repository root, with the indexed #115 ELF available."""
import csv
import hashlib
import json
import struct
import subprocess
import sys
from io import BytesIO
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("Assertions required")
P = Path(__file__).resolve().parent.relative_to(Path.cwd())
out = Path("work/m-bridge-b")
out.mkdir(exist_ok=True)
sha = lambda b: hashlib.sha256(b).hexdigest()
target = Path("artifacts/node/115/hl-node")
digest = sha(target.read_bytes())
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
for action in ("test", "build"):
    subprocess.run(["cargo", "+1.95.0", action, "--release", "--locked", "--offline",
                    "-j2", "--manifest-path", P/"Cargo.toml", "--target-dir", out],
                   check=True, stdout=sys.stderr)

class Image:
    def __init__(self, path):
        self.elf = ELFFile(path.open("rb"))
        assert self.elf["e_machine"] == "EM_X86_64"
        self.sections = {}
        for name in (".rodata", ".data.rel.ro", ".text"):
            s = self.elf.get_section_by_name(name)
            self.sections[name] = s["sh_addr"], s.data()
        self.rel = {}
        for off, info, add in struct.iter_unpack("<QQq", self.elf.get_section_by_name(".rela.dyn").data()):
            assert off not in self.rel
            self.rel[off] = (info, add)

    def read(self, name, a, n):
        start, data = self.sections[name]
        assert start <= a and a+n <= start+len(data)
        return data[a-start:a-start+n]

    def object(self, a, size, slot):
        raw = self.read(".data.rel.ro", a, size)
        assert [i for i in range(-7, size) if a+i in self.rel] == [slot]
        kind, add = self.rel[a+slot]
        assert kind == 8 and raw[slot:slot+8] == bytes(8)
        return raw, add

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def leas(img, start, size):
    for i in md.disasm(img.read(".text", start, size), start):
        if i.mnemonic == "lea" and i.operands[1].mem.base == X86_REG_RIP:
            yield i.address, i.address+i.size+i.disp, i.op_str.split(",")[0]

src = Image(out/"release/bridge_lengths")
dst = Image(target)
symbols = list(src.elf.get_section_by_name(".symtab").iter_symbols())
fmt, = [s for s in symbols if "str$u20$as$u20$serde_core..de..Expected$GT$3fmt" in s.name]
assert fmt["st_size"] == 23
method = src.read(".text", fmt["st_value"], 23)
sv, = [a-24 for a,r in src.rel.items() if r == (8, fmt["st_value"])]
table, _ = src.object(sv, 32, 24)
assert struct.unpack("<4Q", table) == (0, 16, 8, 0)
print("rust table", hex(sv), table.hex(), "slot+24", hex(fmt["st_value"]), method.hex())
models = {}
for s in symbols:
    if "bridge_lengths10diagnostic" not in s.name:
        continue
    refs = list(leas(src, s["st_value"], s["st_size"]))
    for (pc, d, _), (q, v, _) in zip(refs, refs[1:]):
        if v == sv:
            raw, ptr = src.object(d, 16, 0)
            length = int.from_bytes(raw[8:], "little")
            text = src.read(".rodata", ptr, length)
            print("rust", hex(pc), hex(q), hex(d), raw.hex(), hex(ptr), text.hex())
            models[length] = raw, text
assert set(models) == {31, 38}

eh = dst.elf.get_section_by_name(".eh_frame")
cfi = CallFrameInfo(BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                    DWARFStructs(True, 32, 8), for_eh_frame=True)
sites = {31: [0x1800355, 0x1e76bbd, 0x2f846b5, 0x40b6f17, 0x47d75a5],
         38: [0x1808775, 0x1ea9573, 0x2f8d0e5, 0x3ff0cdf, 0x47dfe25]}
bounds = {}
wanted = sites[31]+sites[38]+[0x5c4f180]
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        a,b = (int(row[k],16) for k in ("start_va","end_va"))
        for pc in wanted:
            if a <= pc < b:
                fde = cfi._parse_entry_at(int(row["fde_va"],16)-eh["sh_addr"])
                assert (fde["initial_location"],fde["address_range"]) == (a,b-a)
                bounds[pc] = a,b
assert bounds[0x5c4f180] == (0x5c4f180,0x5c4f197)

def compare(d, v, n):
    raw, ptr = dst.object(d,16,0)
    vt, fn = dst.object(v,32,24)
    assert (raw, dst.read(".rodata",ptr,n)) == models[n]
    assert vt == table and fn == 0x5c4f180 and dst.read(".text",fn,23) == method
    return ptr, fn

rows, records, pool = [], {}, bytearray()
def candidate(a, body, section, label, slot=None, add=None):
    assert dst.read(section,a,len(body)) == body
    key = f"bridge-length-{a:x}"
    path = str(P/"records.json")
    reloc = None
    if slot is not None:
        records[key] = [{"offset":slot,"width":8,"kind":8,"addend":add}]
        reloc = dict(path=path,pointer=[key])
    pos = pool.find(body)
    if pos < 0:
        pos = len(pool)
        pool.extend(body)
    rows.append(dict(id="node115-"+key, target="node115", component="bridge",
        label=label, section=section, address=a, size=len(body), target_body_sha256=sha(body),
        source=dict(path=str(P/"source.hex"),encoding="hex",offset=pos,length=len(body),
                    body_sha256=sha(body)), source_kind="Rust 1.95.0 ThinLTO Serde derive",
        boundary_basis="Linked diagnostic LEA pair, dyn Expected layout and complete str length",
        evidence=path, relocations=reloc))

tables = set()
for n, group in sites.items():
    for pc in group:
        a,b = bounds[pc]
        refs = {i:(addr,reg) for i,addr,reg in leas(dst,a,pc+14-a)}
        d,r = refs[pc]
        v,s = refs[pc+7]
        assert (r,s) in (("rsi","rdx"),("rdx","rcx"))
        ptr,fn = compare(d,v,n)
        print(f"{a:x}..{b:x} {pc:x}",dst.read(".text",pc,14).hex(),
              f"{r}={d:x}-> {ptr:x} {s}={v:x}+18-> {fn:x}",
              dst.read(".data.rel.ro",d,16).hex(),dst.read(".rodata",ptr,n).hex())
        raw,text = models[n]
        label = text.decode()
        candidate(d,raw,".data.rel.ro",label+" descriptor",0,ptr)
        candidate(ptr,text,".rodata",label)
        if v not in tables:
            tables.add(v)
            candidate(v,table,".data.rel.ro","Serde Expected for &str (shared)",24,fn)
assert len(tables)==5 and len({x["address"] for x in rows})==25

# Change only the parsed view in memory, never the ELF.
def reject(label, d=0x641cff0, v=0x641ce90, slot=None, replacement=None):
    if slot is not None:
        prior = dst.rel[slot]
        dst.rel[slot] = replacement
    try:
        compare(d,v,31)
    except AssertionError:
        print("rejected",label,hex(d),hex(v),hex(slot or 0),replacement)
    else:
        raise ValueError("accepted "+label)
    finally:
        if slot is not None:
            dst.rel[slot] = prior

assert dst.object(0x641d000,16,0)[0] == models[31][0]
reject("adjacent Context, identical raw descriptor",d=0x641d000)
reject("adjacent table region",v=0x641ceb0)
reject("wrong string",slot=0x641cff0,replacement=dst.rel[0x641d000])
reject("interior string",slot=0x641cff0,replacement=(8,0x5c8bb1))
reject("wrong relocation type",slot=0x641cff0,replacement=(1,0x5c8bb0))
reject("adjacent method pointer",slot=0x641cea8,replacement=dst.rel[0x641ce88])
compare(0x641cff0,0x641ce90,31)

def encode(data):
    return json.dumps(data,indent=2,sort_keys=True)+"\n"

for row in rows:
    if row["size"] == 32:
        row["dependency"] = "vendored-crates"
files = {"source.hex":pool.hex()+"\n", "records.json":encode(records),
         "candidates.json":encode(dict(schema_version=1,windows=[],data_windows=rows))}
for name,data in files.items():
    (out/name).write_text(data, encoding="utf-8")
    if (P/name).exists():
        assert (P/name).read_text(encoding="utf-8") == data, name
print("matches",len(rows),"bytes",sum(r["size"] for r in rows),"relative",len(records))
