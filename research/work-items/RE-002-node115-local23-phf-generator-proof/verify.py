"""Static node reads and an isolated, native, licensed PHF generator comparison."""
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
V = Path("src/node115-db/vendor")
NODE = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("run without -O")


def digest(data):
    return sha256(data).hexdigest()


def generate(names):
    crates = [
        ("siphasher", "1.0.4", "2018", []),
        ("fastrand", "2.5.0", "2018", []),
        ("phf_shared", "0.13.1", "2021", ["siphasher"]),
        ("phf_generator", "0.13.1", "2021", ["fastrand", "phf_shared"]),
    ]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp)
        rust = ["rustc", "+1.95.0", "-L", f"dependency={out}", "--out-dir", tmp]

        def extern(deps):
            return [f"--extern={dep}={out}/lib{dep}.rlib" for dep in deps]

        for name, version, edition, deps in crates:
            src = V / f"{name}-{version}" / "src/lib.rs"
            subprocess.run([*rust, "--crate-type=rlib", "--crate-name", name,
                            f"--edition={edition}", *extern(deps), src], check=True)
        subprocess.run([*rust, "--edition=2021", *extern(["phf_generator", "phf_shared"]),
                        HERE / "probe.rs"], check=True)
        lines = subprocess.check_output([out / "probe"], text=True,
                                        input="\n".join(names)).splitlines()
    key, bucket, bad_slot, misses = lines[0].split()
    count = (len(names) + 4) // 5
    disps = b"".join(struct.pack("<II", *map(int, row.split())) for row in lines[1:1+count])
    order = list(map(int, lines[1+count:]))
    assert sorted(order) == list(range(len(names)))
    slot = order.index(names.index("EXCHANGE"))
    assert int(misses) > 0 and slot != int(bad_slot)
    print(f"key={key} buckets={count} disps_sha256={digest(disps)}")
    print(f"roundtrips={len(order)} EXCHANGE_slot={slot} control_bucket={bucket} "
          f"d2_xor_1_slot={bad_slot} wrong_lookups={misses}")
    return bytes.fromhex(key)[::-1], disps, slot


node = NODE.read_bytes()
assert digest(node) == DIGEST
print("node115", DIGEST)
source = V / "revm-bytecode-41.0.0/src/opcode.rs"
ops = [(int(code, 16), name) for code, name in
       re.findall(r"^    (0x[0-9A-F]+) => (\w+)", source.read_text(), re.M)]
assert len(ops) == len(dict(ops)) == 154 and ops == sorted(ops)
assert dict(ops)[0xe8] == "EXCHANGE"
names = [name for _, name in ops]
print("opcode.rs", digest(source.read_bytes()))
print("generator_lib.rs", digest((V / "phf_generator-0.13.1/src/lib.rs").read_bytes()))
key, disps, slot = generate(names)
absent = [name for name in names if name.encode() not in node]
print(f"ELF key_hits={node.count(key)} disps_hits={node.count(disps)} "
      f"absent_names={len(absent)} first={absent[:4]}")
assert key not in node and disps not in node and "PUSH32" in absent
with NODE.open("rb") as f:
    elf = ELFFile(f)
    sections = [elf.get_section_by_name(n) for n in
                (".text", ".rodata", ".data.rel.ro", ".eh_frame")]
    rela = elf.get_section_by_name(".rela.dyn").data()
rel = {va: dest for va, kind, dest in struct.iter_unpack("<QQq", rela) if kind == 8}


def read(va, size):
    for sec in sections:
        delta = va - sec["sh_addr"]
        if 0 <= delta <= sec["sh_size"] - size:
            start = sec["sh_offset"] + delta
            return node[start:start+size]
    raise ValueError(hex(va))


def rip(end):
    return end + struct.unpack("<i", read(end-4, 4))[0]


# Focused .eh_frame entries with the shared zR CIE, pcrel sdata4.
cie = 0xca6ed8
assert read(cie+8, 9) == b"\x01zR\0\x01\x78\x10\x01\x1b"
fdes = {0x2997120: 0xd73f64, 0x4333570: 0xe9cc60, 0x50b5f00: 0xf4f058}
tables = [0x6441210, 0x6441f00, 0x6485ef8, 0x6486c60, 0x649eea0]
for base in tables:
    targets = [rel[base + 8*i] for i in range(256)]
    default = targets[0x0c]
    assert [i for i, t in enumerate(targets) if t != default] == list(dict(ops))
    assert targets[0xe8] in fdes and targets[slot] == default
    print(f"table={base:#x} ordinal[{slot}]={targets[slot]:#x} "
          f"E8_rela={base+8*0xe8:#x}->{targets[0xe8]:#x}")
assert {rel[b+8*0xe8] for b in tables} == set(fdes)


def stack_site(location, relocations):
    n, line, col = struct.unpack("<QII", read(location+8, 16))
    path = read(relocations[location], n)
    return path.endswith(b"/revm-interpreter/src/instructions/stack.rs") and (line, col) == (100, 51)


for start, fde in fdes.items():
    length, back, delta, size = struct.unpack("<IIiI", read(fde, 16))
    assert (length, fde+4-back, fde+8+delta, size) == (20, cie, start, 190)
    body = read(start, size)
    assert digest(body[:180]) == "ac37704571fdd764abcec769f36d793d0e993a69d1940061f0c15329a816425f"
    assert body[177:180] == b"\x48\x8d\x3d" and body[184:186] == b"\xff\x15"
    location, got = rip(start+184), rip(start+190)
    assert stack_site(location, rel)
    assert not stack_site(location, {location: rel[location]+1})
    assert (got, rel[got]) == (0x64df848, 0x1681e40)
    assert [a for a, t in rel.items() if t == start] == [
        b+8*0xe8 for b in tables if rel[b+8*0xe8] == start]
    print(f"fde={fde:#x} start={start:#x} size={size} sha256={digest(body)} "
          f"location={location:#x}->{rel[location]:#x} stack.rs:100:51 "
          f"call={got:#x}->{rel[got]:#x}")
print("Location path RELATIVE addend +1 rejected=3/3")
