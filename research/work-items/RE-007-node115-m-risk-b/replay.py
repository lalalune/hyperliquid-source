# SPDX-License-Identifier: MIT
import bisect, hashlib, json, re, struct, subprocess, sys
from pathlib import Path
from collections import Counter, defaultdict
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

assert __debug__
P = Path(__file__).parent.relative_to(Path.cwd())
W = Path("work/mrisk")
EXCHANGE_TYPES = {"OutcomeSideSpec", "OutcomeSpec", "OutcomeTracker", "SettledOutcomeHistory", "SettledOutcomeSpec"}  # reviewed exchange types, RE-001 type-owners.tsv
sha = lambda x: hashlib.sha256(x).hexdigest()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node")
assert sha(node.read_bytes()) == digest
subprocess.run(["cargo", "+1.95.0", "build", "-j2", "--locked", "--offline", "--release",
                "--manifest-path", P/"Cargo.toml", "--target-dir", W], check=True)

class Image:
    def __init__(self, path):
        self.elf = ELFFile(path.open("rb"))
        self.sections = {}
        for name in (".text", ".data.rel.ro", ".rodata"):
            s = self.elf.get_section_by_name(name)
            self.sections[name] = s["sh_addr"], s.data()
        self.rel = {}
        for a, t, v in struct.iter_unpack("<QQq", self.elf.get_section_by_name(".rela.dyn").data()):
            if self.get(".data.rel.ro", a, 8):
                assert a % 8 == 0 and a not in self.rel
                self.rel[a] = t, v

    def get(self, name, a, n):
        base, data = self.sections[name]
        i = a-base
        if 0 <= i <= len(data)-n:
            return data[i:i+n]

    def table(self, p):
        return self.get(".data.rel.ro", p, 32)

    def slot(self, p):
        if all(p+i not in self.rel for i in (0, 8, 16)):
            return self.rel.get(p+24)

    def method(self, a):
        code = self.get(".text", a, 25)
        if code and code[11:14] == b"\x48\x8d\x35" and code[18] == 186:
            v = a+18+struct.unpack_from("<i", code, 14)[0]
            n = int.from_bytes(code[19:23], "little")
            return code, v, self.get(".rodata", v, n)

src = Image(W/"release/risk_tables")
methods = {s["st_value"] for s in src.elf.get_section_by_name(".symtab").iter_symbols()
           if "Expected" in s.name and s["st_size"] == 25}
models = {}
for slot, (kind, a) in src.rel.items():
    if kind != 8 or a not in methods:
        continue
    q = slot-24
    code, lit, name = src.method(a)
    raw = src.table(q)
    assert src.slot(q) == (8, a) and raw == struct.pack("<4Q", 0, 0, 1, 0)
    assert name not in models
    models[name] = q, a, lit, code, raw
assert len(models) == 22
dst = Image(node)
fde = {}
for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
    a, b = line.split()[:2]
    fde[int(a, 16)] = int(b, 16)
starts = sorted(fde)
base, text = dst.sections[".text"]
uses = defaultdict(list)
for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", text):
    i = m.start()
    p = base+i+7+struct.unpack_from("<i", text, i+3)[0]
    if p+24 in dst.rel:
        uses[p].append(base+i)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def witness(p):
    for site in uses[p]:
        start = starts[bisect.bisect_right(starts, site)-1]
        if site+7 <= fde[start]:
            ins = next(md.disasm(dst.get(".text", site, 7), site))
            if ins.mnemonic == "lea" and ins.size == 7 and site+7+ins.operands[1].mem.disp == p:
                return [hex(start), hex(site), ins.bytes.hex()]

def equal(name, raw, slot, shift=0):
    q, a, lit, code, expected = models[name]
    if raw != expected or not slot or slot[0] != 8:
        return False
    target = slot[1]
    if fde.get(target) != target+25 or not (body := dst.method(target)):
        return False
    actual, v, string = body
    if shift:
        v += shift
        string = dst.get(".rodata", v, len(name))
        actual = actual[:14]+struct.pack("<i", v-target-18)+actual[18:]
    placed = code[:14]+struct.pack("<i", v-target-18)+code[18:]
    return placed == actual and name == string

rows, candidates, blob = [], [], bytearray()
counts = Counter()
for slot, (kind, a) in sorted(dst.rel.items()):
    if kind != 8 or fde.get(a) != a+25 or not (body := dst.method(a)):
        continue
    actual, v, name = body
    if name not in models:
        continue
    p = slot-24
    raw = dst.table(p)
    assert equal(name, raw, dst.slot(p)), hex(p)
    use = witness(p)
    assert use, hex(p)
    q, method, lit, code, expected = models[name]
    adjacent = next((j for j in (p-32,p+32) if dst.table(j)==raw and dst.slot(j)
                     and dst.slot(j)[0]==8 and fde.get(dst.slot(j)[1])==dst.slot(j)[1]+25
                     and dst.method(dst.slot(j)[1]) and dst.method(dst.slot(j)[1])[2]!=name), None)
    if adjacent:
        assert not equal(name, dst.table(adjacent), dst.slot(adjacent))
        counts["adjacent"] += 1
    assert not equal(name, raw, (8, a+1))
    assert not equal(name, raw, (1, a))
    assert not equal(name, raw[:16]+bytes(8)+raw[24:], dst.slot(p))
    assert not equal(name, raw, dst.slot(p), shift=1)
    counts["tables"] += 1
    idx = len(rows)
    rows.append(dict(address=hex(p), name=name.decode(), use=use, target=[hex(a), actual.hex(), hex(v)],
                     source=[hex(q), hex(method), code.hex(), hex(lit)], adjacent=hex(adjacent) if adjacent else None,
                     relocations=[dict(offset=24,width=8,kind=8,addend=a)]))
    candidates.append(dict(id=f"node115-risk-expected-{p:x}", target="node115",
        component="exchange" if name.decode().split()[-1] in EXCHANGE_TYPES else "risk",
        label=f"{name.decode()} Expected vtable ({hex(p)})", section=".data.rel.ro", address=p,
        size=32, target_body_sha256=sha(raw), source=dict(path=str(P/"tables.bin"),encoding="binary",
        offset=len(blob),length=32,body_sha256=sha(expected)), source_kind="rustc 1.95.0 serde_core Expected vtable",
        boundary_basis="Linked one-method Expected object, three header words and RELATIVE slot at +24",
        evidence=str(P/"records.json"), relocations=dict(path=str(P/"records.json"),pointer=["tables",idx,"relocations"])))
    blob.extend(expected)
print(counts, len(set(r["name"] for r in rows)), len(set(r["target"][0] for r in rows)))
assert counts["tables"] == 116 and counts["adjacent"] == 116
for filename, data in [("tables.bin", bytes(blob)), ("records.json", dict(target_sha256=digest,
        controls=dict(adjacent=counts["adjacent"], each_of_slot_plus_one_wrong_kind_bad_align_shifted_literal=len(rows)),
        tables=rows)), ("candidates.json",dict(schema_version=1,windows=[],data_windows=candidates))]:
    if not isinstance(data, bytes):
        data = (json.dumps(data, separators=(",",":"))+"\n").encode()
    (W/filename).write_bytes(data)
    if "--emit" not in sys.argv:
        assert data == (P/filename).read_bytes(), filename
