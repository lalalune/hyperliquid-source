"""RE-011 #3922: bind the adapter to the released Bytes dispatch tables."""
import json
import re
import sys
import tarfile
import tempfile
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
from elftools.elf.elffile import ELFFile
import elftools

node = Path("artifacts/node/115/hl-node")
crate = Path(sys.argv[1])
for path, expected in [
    (node, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"),
    (crate, "1e748733b7cbc798e1434b6ac524f0c1ff2ab456fe201501e6497c8417a4fc33"),
]:
    assert sha256(path.read_bytes()).hexdigest() == expected
    print(path.name, expected)
print(sys.version.split()[0], "pyelftools", elftools.__version__)
for cmd in ("rustc", "readelf"):
    print(check_output([cmd, "--version"], text=True).splitlines()[0])

elf = ELFFile(node.open("rb"))
def read(section, va, n):
    s = elf.get_section_by_name(section)
    offset = va - s["sh_addr"]
    assert 0 <= offset <= s["sh_size"] - n
    elf.stream.seek(s["sh_offset"] + offset)
    return elf.stream.read(n)

relative = {}
for line in check_output(["readelf", "-rW", node], text=True).splitlines():
    if "R_X86_64_RELATIVE " in line:
        slot, info, kind, dest = line.split()
        relative[int(slot, 16)] = int(dest, 16)
frames = check_output(["readelf", "-wf", node], text=True)
catalogue = Path("research/catalogue/byte-coverage.json").read_text(encoding="utf-8")
records = {}
for m in re.finditer(r'\{"id":"[^"]*-(?:161[bc][0-9a-f]{3}|16ef310)"[^{}]*\}', catalogue):
    row = json.loads(m.group())
    if "target_body_sha256" in row:
        records[row["start"]] = row

def validate(va, name):
    row = records[va]
    end = row["end"]
    assert row["relocation_qualified"] and name in row["label"]
    assert f"pc={va:016x}..{end:016x}" in frames
    body = read(".text", va, end-va)
    assert sha256(body).hexdigest() == row["target_body_sha256"]
    print(hex(va), hex(end), name, row["id"], row["target_body_sha256"])
    return body

adapter = validate(0x16ef310, "alloy")
print(adapter.hex())
tables = {}
for key, pc, opcode in [
    ("static", 0x16ef3ba, "488d05"), ("shared", 0x16ef3a2, "488d05"),
    ("promotable_even", 0x16ef36a, "488b05"), ("promotable_odd", 0x16ef3cf, "488b05")
]:
    ins = read(".text", pc, 7)
    assert ins[:3].hex() == opcode
    ref = pc + 7 + int.from_bytes(ins[3:], "little", signed=True)
    base = relative[ref] if opcode == "488b05" else ref
    raw = read(".data.rel.ro", base, 40)
    print(key, hex(pc), ins.hex(), hex(ref), hex(base), raw.hex())
    tables[key] = raw, [relative[base+i] for i in range(0, 40, 8)]

def build():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        with tarfile.open(crate) as a:
            a.extractall(tmp, filter="data")
        check_output(["rustc", "--edition=2021", "--crate-name=bytes", "--crate-type=lib",
                      "--cfg", 'feature="std"', "-Copt-level=3", "-Coverflow-checks=yes",
                      "--emit=obj", "bytes-1.11.1/src/lib.rs", "-o", "bytes.o"], cwd=tmp)
        obj = ELFFile(open(tmp+"/bytes.o", "rb"))
        result = {}
        bodies = {}
        for section in obj.iter_sections():
            if not section.name.startswith(".rela.data.rel.ro.") or section.num_relocations() != 5:
                continue
            syms = obj.get_section(section["sh_link"])
            rels = list(section.iter_relocations())
            symbols = [syms.get_symbol(r["r_info_sym"]) for r in rels]
            names = [s.name or obj.get_section(s["st_shndx"]).name for s in symbols]
            first = re.search(r'bytes5bytes\d+(static|shared|promotable_even|promotable_odd)_clone17h', names[0])
            if not first:
                continue
            assert [(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in rels] == [
                (i, 1, 0) for i in range(0, 40, 8)]
            key = first[1]
            assert key not in result
            result[key] = obj.get_section(section["sh_info"]).data(), [
                re.search(r'bytes5bytes\d+([a-z_]+)17h', n)[1] for n in names]
            for symbol, name in zip(symbols, result[key][1]):
                code = obj.get_section(symbol["st_shndx"])
                assert code.name.startswith(".text.") and symbol["st_value"] == 0
                assert symbol["st_size"] in (0, code.data_size)
                bodies[name] = code.data()
        return result, bodies

source, bodies = build()
assert (source, bodies) == build() and source.keys() == tables.keys()
def matches(key, raw, slots):
    data, names = source[key]
    return data == raw and len(slots) == 5 and all(
        "bytes"+str(len(n))+n in records[va]["label"] for va, n in zip(slots, names))

for key, (raw, slots) in tables.items():
    assert matches(key, raw, slots)
    for name, addr in zip(source[key][1], slots):
        target = validate(addr, name)
        built = bodies[name]
        print("target", target.hex())
        print("object", built.hex())
        print("raw", len(target), len(built), "different extents" if len(target) != len(built)
              else [i for i, (a, b) in enumerate(zip(target, built)) if a != b])
    assert not matches(key, bytes([raw[0]^1])+raw[1:], slots)
    for i in range(5):
        swapped = slots.copy()
        j = (i+1)%5
        swapped[i], swapped[j] = swapped[j], swapped[i]
        assert not matches(key, raw, swapped)
assert len({a for _, slots in tables.values() for a in slots}) == 19
print("2 builds: 160/160 raw placeholder bytes, 20/20 symbolic edges, 19 FDEs")
print("rejected 4 corrupt data bytes and 20 slot swaps")
