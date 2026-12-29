"""MIT. Run at repository root. No executable under comparison is run."""
import bisect
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
OUT = Path("work/staking-b")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = Cs(CS_ARCH_X86, CS_MODE_64)


def check(ok, context):
    if not ok:
        raise ValueError(context)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, path):
        self.sha = digest(path.read_bytes())
        self.elf = ELFFile(path.open("rb"))
        self.sections = {}
        for name in (".text", ".data.rel.ro", ".rodata"):
            sec = self.elf.get_section_by_name(name)
            self.sections[name] = sec["sh_addr"], sec.data()
        self.rel = {}
        for a, info, value in struct.iter_unpack("<QQq", self.elf.get_section_by_name(".rela.dyn").data()):
            check(a not in self.rel, a)
            self.rel[a] = (info, value)

    def read(self, name, addr, n):
        base, data = self.sections[name]
        i = addr - base
        check(0 <= i <= len(data) - n, hex(addr))
        return data[i:i+n]

    def table(self, addr):
        raw = self.read(".data.rel.ro", addr, 32)
        check([i for i in range(-7, 32) if addr+i in self.rel] == [24], "slot layout")
        kind, method = self.rel[addr+24]
        check(kind == 8, "relative")
        return raw, method

    def method(self, addr):
        code = self.read(".text", addr, 25)
        ins = list(md.disasm_lite(code, addr))
        check([x[2] for x in ins] == ["mov", "mov", "mov", "lea", "mov", "jmp"]
              and ins[3][:2] == (addr+11, 7) and "rsi, [rip" in ins[3][3]
              and ins[4][3].startswith("edx, ") and ins[5][3] == "rax", hex(addr))
        literal = addr + 18 + struct.unpack_from("<i", code, 14)[0]
        size = struct.unpack_from("<I", code, 19)[0]
        return code, literal, self.read(".rodata", literal, size)


def compare(raw, slot, method, built, expected):
    data, dest, text = method
    other, _, (code, _, label) = built
    check(raw == other, "table bytes")
    check(slot == expected, "slot target")
    check(text == label, "literal bytes")
    placed = code[:14] + struct.pack("<i", dest-slot-18) + code[18:]
    check(placed == data, "placed body")


subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j2", "--release",
                "--manifest-path", str(P/"Cargo.toml"), "--target-dir", str(OUT)], check=True)
ours = Image(OUT/"release/staking_expected")
node = Image(Path("artifacts/node/115/hl-node"))
check(node.sha == SHA, "target")
symbols = {s["st_value"] for s in ours.elf.get_section_by_name(".symtab").iter_symbols()
           if "serde_core..de..Expected" in s.name and s["st_size"] == 25}
built = {}
for loc, (kind, addr) in ours.rel.items():
    if kind == 8 and addr in symbols:
        raw, fn = ours.table(loc-24)
        m = ours.method(fn)
        name = m[2].decode().split()[-1]
        check(name not in built, name)
        built[name] = raw, loc-24, m
check(len(built) == 31, len(built))

fde = {}
for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
    a, end = line.split()[:2]
    fde[int(a, 16)] = int(end, 16)
starts = sorted(fde)
windows = json.loads(Path("research/byte-windows/fp-staking.json").read_text(encoding="utf-8"))["windows"]
slots = {w["start"]: w for w in windows if w["component"] == "staking"
         and w["evidence"].endswith("/RE-008-alt-chain-diagnostics/records.json")
         and w["end"]-w["start"] == 25}
tables = {a-24: fn for a, (kind, fn) in node.rel.items() if kind == 8 and fn in slots}
check(len(tables) == 168 and len(slots) == 96 and set(tables.values()) == slots.keys(), "scope")

# Record one instruction-boundary witness per table when found.
refs = {}
base, body = node.sections[".text"]
for match in re.finditer(rb"(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])", body):
    pos = match.start()
    pc = base + pos
    va = pc + 7 + struct.unpack_from("<i", body, pos+3)[0]
    if va not in tables or va in refs:
        continue
    start = starts[bisect.bisect_right(starts, pc)-1]
    if pc+7 <= fde[start] and any(i == pc and n == 7 and op == "lea"
            for i, n, op, _ in md.disasm_lite(body[start-base:pos+7], start)):
        refs[va] = [hex(start), hex(pc)]

check(len(refs) == len(tables), "missing LEA")
if sys.argv[1:] == ["--record"]:
    ordered = sorted(tables)
    for path in [Path("research/data-windows.json"), *Path("research/data-windows").glob("*.json")]:
        for row in json.loads(path.read_text(encoding="utf-8")).get("data_windows", []):
            i = bisect.bisect_left(ordered, row["address"] + row["size"])
            if i:
                check(ordered[i-1]+32 <= row["address"], row["id"])
    print("registry overlaps 0")
records, rows, blob = [], [], bytearray()
tests = {}
for va, slot in sorted(tables.items()):
    w = slots[slot]
    name = w["label"].split()[1]
    source = built[name]
    raw, fn = node.table(va)
    m = node.method(fn)
    check(fde[fn] == fn+25 and digest(m[0]) == w["target_body_sha256"], name)
    compare(raw, fn, m, source, slot)
    rec = dict(va=hex(va), visitor=name, lea=refs.get(va), slot=hex(fn), literal=hex(m[1]),
               text=m[2].decode(), rebuilt_table=hex(source[1]),
               rebuilt_slot=hex(ours.rel[source[1]+24][1]), rebuilt_literal=hex(source[2][1]),
               rebuilt_code=source[2][0].hex(), target_code=m[0].hex(),
               relocations=[dict(offset=24, width=8, kind=8, addend=fn)])
    records.append(rec)
    rows.append(dict(id=f"node115-staking-expected-{va:x}", target="node115", component="staking",
        label=f"{name} Expected vtable ({va:#x})", section=".data.rel.ro", address=va, size=32,
        target_body_sha256=digest(raw), source=dict(path=str(P/"tables.bin"), encoding="binary",
        offset=len(blob), length=32, body_sha256=digest(source[0])),
        source_kind="rustc 1.95.0 linked serde_core Expected vtable",
        boundary_basis="Complete null drop, size, alignment and single fmt slot with RELATIVE at +24",
        evidence=str(P/"records.json"), relocations=dict(path=str(P/"records.json"),
        pointer=["tables", len(records)-1, "relocations"])))
    blob.extend(source[0])

    def reject(test, reason, *args):
        try:
            compare(*args)
        except ValueError as e:
            check(str(e) == reason, e)
            tests[test] = tests.get(test, 0)+1
        else:
            raise ValueError(test)

    reject("alignment", "table bytes", raw[:16]+bytes([2])+raw[17:], fn, m, source, slot)
    reject("literal", "literal bytes", raw, fn, (*m[:2], m[2][1:]+b"!"), source, slot)
    reject("method", "placed body", raw, fn, (b"\x90"+m[0][1:], *m[1:]), source, slot)
    if va+32 in tables and tables[va+32] != slot:
        adj, wrong = node.table(va+32)
        other = node.method(wrong)
        reject("adjacent", "slot target", adj, wrong, other, source, slot)
        if other[2] != m[2]:
            reject("wrong_pointee", "literal bytes", adj, wrong, other, source, wrong)
    for wrong in slots:
        other = node.method(wrong)
        if len(other[2]) == len(m[2]) and other[2] != m[2]:
            code = m[0][:14] + struct.pack("<i", other[1]-fn-18) + m[0][18:]
            reject("same_length", "literal bytes", raw, fn, (code, *other[1:]), source, slot)
            break

check(set(tests) == {"alignment","literal","method","adjacent","wrong_pointee","same_length"}, tests)
report = dict(target_sha256=SHA, tables=records)
for file, data in [("records.json", report), ("candidates.json", dict(schema_version=1, windows=[], data_windows=rows)),
                   ("tables.bin", blob)]:
    result = data if isinstance(data, bytearray) else (json.dumps(data, indent=1)+"\n").encode()
    if sys.argv[1:] == ["--record"]:
        (P/file).write_bytes(result)
    check((P/file).read_bytes() == result, file)
print(SHA, "tables", len(rows), "bytes", len(blob), "LEA witnesses", len(refs))
print("methods", len(slots), "source types", len(built), "raw", blob[:32].hex())
print("rejected", tests)
