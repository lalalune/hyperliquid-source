"""Offline #115 risk pair and integer visitor proof. Run from repository root."""
import csv
import hashlib
import json
import struct
import subprocess
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BUILD = Path("work/r40/pairs-build")
CARGO = ["cargo", "+1.95.0", "rustc", "--manifest-path",
         "src/node115-risk-newtype-de/Cargo.toml", "--target-dir", str(BUILD),
         "--offline", "--locked", "--release", "-j2", "--bin", "risk_pairs",
         "-q", "--", "-C", "save-temps"]
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
node = Path("artifacts/node/115/hl-node")
assert hashlib.sha256(node.read_bytes()).hexdigest() == SHA
print("node", SHA)
stream = node.open("rb")
elf = ELFFile(stream)
sections = [s for s in elf.iter_sections() if s["sh_flags"] & 2 and s["sh_type"] != "SHT_NOBITS"]


def read(a, n):
    s = next(s for s in sections if s["sh_addr"] <= a and a+n <= s["sh_addr"]+s["sh_size"])
    stream.seek(s["sh_offset"] + a - s["sh_addr"])
    return stream.read(n)


relative = {a: v for a, kind, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
            if kind == 8}
pairs = {"Question": 0x31aa0a0, "Outcome": 0x3296500}
peers = {"Question": (0x3171450, 0x31722ce), "Outcome": (0x30b07c0, 0x30b2038),
         "SettledOutcome": (0x33af520, 0x33b0a96)}
wanted = set(pairs.values()) | {x[0] for x in peers.values()} | {
    0x3c0bf40, 0x3c04a00, 0x3c05340, 0x2f48380, 0x14b7aa0, 0x1529cc0, 0x2f7fe90}
bodies = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        a = int(row["start_va"], 16)
        if a not in wanted:
            continue
        p = int(row["fde_va"], 16)
        size, back, delta, length = struct.unpack("<IIiI", read(p, 16))
        cie = p+4-back
        assert size >= 12 and cie == int(row["cie_va"], 16)
        assert read(cie+8, 3) == b"\x01zR" or read(cie+8, 5) == b"\x01zPLR"
        assert p+8+delta == a and a+length == int(row["end_va"], 16)
        bodies[a] = read(a, length)
        print(f"FDE {p:#x} {a:#x}+{length}")
assert bodies.keys() == wanted


def insns(a):
    return {i.address: i for i in md.disasm(bodies[a], a)}


def show(i):
    print(f"{i.address:#x} {i.mnemonic} {i.op_str}")
    return i


def rip(i):
    return i.address + i.size + i.disp


def edge(i, op):
    assert i.mnemonic == op
    return show(i).operands[0].imm


wrappers = {}
for name, (parent, site) in peers.items():
    a = edge(insns(parent)[site], "call")
    wrappers[name] = a
    load, count, tail = insns(a).values()
    assert len(bodies[a]) == 17 and load.mnemonic == "lea" and count.mnemonic == "mov"
    assert count.operands[1].imm == len(name) and read(rip(load), len(name)) == name.encode()
    print(name, hex(rip(show(load))))
    assert edge(tail, "jmp") == 0x2f48380

de = insns(0x2f48380)
for a in (0x2f48388, 0x2f4838c, 0x2f483e0, 0x2f48439, 0x2f4843d,
          0x2f48493, 0x2f48496, 0x2f484a5, 0x2f484aa):
    show(de[a])
assert edge(de[0x2f4838c], "jne") == 0x2f483ab
slot = rip(de[0x2f48496])
num = relative[slot]
print(f"RELATIVE {slot:#x} -> {num:#x}")
prior = HERE.parent / "RE-002-node115-rmp-primitive-link"
record = next(r for r in json.loads((prior/"linked-comparison.json").read_text())["records"]
              if r["id"] == f"node115-rmp-json-w13-{num:x}")
assert hashlib.sha256(bodies[num]).hexdigest() == record["linked_sha256"]
n = insns(num)
table = rip(show(n[0x14b7ab5]))
for marker, dest in [(0xe0, 0x14b7b9e), (0xcf, 0x14b7cc0), (0xd3, 0x14b7c8d)]:
    cell = table + 4*(marker-0xc0)
    assert table + struct.unpack("<i", read(cell, 4))[0] == dest
    print(f"marker {marker:#x} cell {cell:#x} -> {dest:#x}")
for a in (0x14b7b9e, 0x14b7ba0, 0x14b7d45, 0x14b7d49, 0x14b7d55, 0x14b7d5a,
          0x14b7cc8, 0x14b7ccc, 0x14b7cdd, 0x14b7cff, 0x14b7d0a, 0x14b7d0e, 0x14b7cb4):
    show(n[a])
vtable = rip(show(n[0x14b7d69]))
fmt = relative[vtable+24]
print(f"Expected RELATIVE {vtable+24:#x} -> {fmt:#x}")
formatter = insns(fmt)
literal = rip(show(formatter[fmt+11]))
width = show(formatter[fmt+18]).operands[1].imm
assert read(literal, width) == b"usize"
print(hex(literal), read(literal, width))

alt = HERE.parent / "RE-008-alt-state-decoders"
rows = json.loads((alt/"census.json").read_text())["windows"]
old = (alt/"bodies.bin").read_bytes()
for a in pairs.values():
    r = next(r for r in rows if r["start"] == a)
    raw = old[r["offset"]:r["offset"]+len(bodies[a])]
    diff = {i for i, (x, y) in enumerate(zip(raw, bodies[a])) if x != y}
    fields = {rel["offset"]+j for rel in r["relocations"] for j in range(4)}
    assert len(raw) == 2315 and len(diff) == 150 and diff <= fields
    print(f"prior {a:#x} raw differences {len(diff)} / {len(raw)} field bytes {len(fields)}")

print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
print(" ".join(CARGO))
subprocess.run(CARGO, check=True)
out = BUILD/"release"
with (out/"risk_pairs").open("rb") as f:
    linked = ELFFile(f)
    symbols = {s.name: s for s in linked.get_section_by_name(".symtab").iter_symbols()}
    def linked_bytes(addr, length):
        f.seek(next(linked.address_offsets(addr, length)))
        return f.read(length)

    names = set()
    for name, s in symbols.items():
        if "Expected$GT$3fmt" in name and s["st_size"] == 25:
            address = s["st_value"]
            code = linked_bytes(address, 25)
            load = list(md.disasm(code, address))[3]
            if linked_bytes(rip(load), 5) == b"usize":
                names.add(name)
    assert names

seen = set()
found_fmt = False
for path in sorted((out/"deps").glob("risk_pairs-*.risk_pairs.*rcgu.o")):
    with path.open("rb") as f:
        obj = ELFFile(f)
        for sec in obj.iter_sections():
            if not sec.name.startswith(".rela.text."):
                continue
            sym = sec.name[len(".rela.text."):]
            if sym not in symbols:
                continue
            if sym not in names and "9any_inner" not in sym:
                continue
            code = obj.get_section(sec["sh_info"]).data()
            syms = obj.get_section(sec["sh_link"])
            rel = {}
            for entry in sec.iter_relocations():
                s = syms.get_symbol(entry["r_info_sym"])
                key = s.name or obj.get_section(s["st_shndx"]).name
                rel[entry["r_offset"]] = (entry["r_info_type"], entry["r_addend"], key)
            if sym in names:
                assert list(rel) == [14] and rel[14][:2] == (2, -4)
                assert code[:14] == bodies[fmt][:14] and code[18:] == bodies[fmt][18:]
                print("Expected::fmt", code.hex(), "+0xe R_X86_64_PC32 usize -4")
                found_fmt = True
                continue
            assert len(code) == 2325
            assert rel[0x668][:2] == (4, -4) and "7any_num" in rel[0x668][2]
            start, end = 0x66c, 0x73c
            assert [k for k in rel if start <= k < end] == [0x690]
            kind, add, callee = rel[0x690]
            assert (kind, add) == (4, -4)
            name = next(k for k in pairs if ".."+k+"$GT$11deserialize" in callee)
            assert name not in seen
            seen.add(name)
            a = pairs[name]
            t = insns(a)
            assert rip(show(t[a+0x65c])) == slot
            assert edge(t[a+0x685], "call") == wrappers[name]
            assert edge(t[a+0x854], "call") == 0x2f7fe90
            for off in (0x66c, 0x673, 0x679, 0x68f, 0x697, 0x6e4, 0x6f2, 0x6f7, 0x6fe, 0x703):
                show(t[a+off])
            built = code[start:end]
            actual = bodies[a][0x662:0x732]
            pos = 0x690-start
            # Evaluate the ELF PLT32 expression against the independent peer symbol.
            def matches(dest):
                return (built[:pos] == actual[:pos] and built[pos+4:] == actual[pos+4:]
                        and dest + add - (a+0x662+pos) == struct.unpack_from("<i", actual, pos)[0])

            assert matches(wrappers[name])
            other = next(k for k in pairs if k != name)
            assert not matches(wrappers[other])
            print(name, "object +0x66c..0x73c", built.hex())
            print(f"+0x690 R_X86_64_PLT32 {name}::deserialize -4 (preceding +0x668 PLT32 any_num -4)")
            print(f"target {a+0x662:#x}..{a+0x732:#x}", actual.hex())
            print("raw differences", sum(x != y for x,y in zip(built,actual)),
                  "predicted 208/208, swapped", other, "rejected")
assert seen == pairs.keys() and found_fmt
tests = CARGO[:2] + ["test"] + CARGO[3:CARGO.index("--bin")] + ["--bin", "risk_pairs", "--test", "adversarial_115"]
print(" ".join(tests))
result = subprocess.run(tests, stdout=subprocess.PIPE, text=True, check=True)
passed = sorted(line for line in result.stdout.splitlines() if line.endswith(" ... ok"))
assert len(passed) == 4
print(*passed, sep="\n")
print("PASS")
