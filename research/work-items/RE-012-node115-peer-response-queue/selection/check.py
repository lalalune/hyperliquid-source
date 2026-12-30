"""Verify the complete peer filter specialization against offline ELF records."""
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess
import sys

if not __debug__:
    raise SystemExit("requires assertions")
here = Path(__file__).resolve().parent
out = Path(sys.argv[1])
node = Path("artifacts/node/115/hl-node")
base = 0x5acbae0
elf = node.read_bytes()


def run(*args):
    return subprocess.check_output(args, text=True)


def digest(data):
    return sha256(data).hexdigest()


def code(va, size):
    return elf[va - 4096:va - 4096 + size]


assert digest(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #115", digest(elf), sys.version.split()[0], run("rustc", "+1.95.0", "-V").strip(),
      run("objdump", "-v").splitlines()[0])
print("selection.rs", digest(Path("src/node115-peer-queue/selection.rs").read_bytes()))
frames = run("readelf", "-wf", node)
for start, end in [(base, base+774), (0x2cc1120, 0x2cc971b), (0x5963a10, 0x5963a9e)]:
    row, = re.findall(f"^.*FDE .*pc={start:016x}\\.\\.{end:016x}$", frames, re.M)
    print(row)
for site, dest in [(0x2cc6a03, base), (0x2cc6a3c, 0x2486360)]:
    assert code(site, 1) == b"\xe8" and site+5+struct.unpack("<i", code(site+1, 4))[0] == dest
print("caller 2cc69f0", code(0x2cc69f0, 0x51).hex())
dyn = run("readelf", "-Wr", node)
for slot, addr in [(0x64df480, 0x6355830), (0x64df498, 0x141e264), (0x64df4a0, 0x635de30)]:
    row, = re.findall(f"^{slot:016x} .*R_X86_64_RELATIVE +{addr:x}$", dyn, re.M)
    print(row)
assert "_Unwind_Resume@plt>" in run("objdump", "-d", "--start-address=0x63f0a50",
                                    "--stop-address=0x63f0a56", node)
assert code(0x63f0a50, 6) == bytes.fromhex("ff2522d70f00")
row, = re.findall(r"^00000000064ee178 .*JUMP_SLOT .* _Unwind_Resume@.*$", dyn, re.M)
print(row)
tree = bytes.fromhex((here.parent/"tree-next-link/linked.hex").read_text(encoding="utf-8"))
assert len(tree) == 548 and tree == code(0x5135900, 548)
for va, family, name, offset, length in [
    (0x5963a10, "RE-002-node115-sort-reverse-link", "linked-code.bin", 252537, 142),
    (0x6355830, "RE-002-node115-jemalloc-source-link", "linked-code.bin", 50066, 194),
    (0x635de30, "RE-002-node115-jemalloc-source-link", "linked-code.bin", 84307, 165),
    (0x141e264, "RE-001-node115-reserve-growth", "linked.bin", 67, 21),
]:
    witness = (here.parents[1]/family/name).read_bytes()[offset:offset+length]
    assert witness == code(va, length)
    print(hex(va), family, length, digest(witness))


def extract(folder):
    found = []
    for path in folder.glob("sel.sel.*.rcgu.o"):
        for row in run("objdump", "-h", path).splitlines():
            if ".text." in row and "SpecFromIterNested" in row:
                _, section, size, _, _, off, *_ = row.split()
                pos = int(off, 16)
                body = path.read_bytes()[pos:pos+int(size, 16)]
                symbol, = [s for s in run("nm", "-S", path).splitlines()
                           if s.endswith(" " + section[6:])]
                assert int(symbol.split()[0], 16) == 0 and int(symbol.split()[1], 16) == len(body)
                records = run("objdump", "-r", "-j", section, path).split("VALUE\n")[1].strip()
                found.append((body, records))
    result, = found
    return result


default, _ = extract(out/"default")
print("default import extent", len(default), digest(default))
assert len(default) != 774
raw, records = extract(out/"a")
assert (raw, records) == extract(out/"b")
assert len(raw) == 774
print("two builds", len(raw), digest(raw))
print("object", raw.hex())
print(records)
bindings = [
    ("PLT32", "btree..map..Iter", 0x5135900),
    ("GOTPCREL", "_rjem_malloc", 0x64df480),
    ("PLT32", "btree..map..Iter", 0x5135900),
    ("PLT32", "do_reserve_and_handle", 0x5963a10),
    ("GOTPCREL", "raw_vec12handle_error", 0x64df498),
    ("GOTPCREL", "_rjem_sdallocx", 0x64df4a0),
    ("PLT32", "_Unwind_Resume", 0x63f0a50),
]


def link(shift=None):
    placed = bytearray(raw)
    for i, (row, (kind, symbol, address)) in enumerate(zip(records.splitlines(), bindings, strict=True)):
        off, ty, ref = row.split()
        p = int(off, 16)
        assert ty == "R_X86_64_"+kind and symbol in ref and ref.endswith("-0x0000000000000004")
        assert placed[p:p+4] == bytes(4)
        struct.pack_into("<i", placed, p, address + (shift == i) - 4 - (base+p))
    return placed


target = code(base, 774)
linked = link()
assert linked == target
print("target", target.hex())
print("raw equal", sum(a == b for a, b in zip(raw, target)), "linked 774/774", digest(linked))
for index in range(7):
    assert link(index) != target
for va in [0x5acbb6d, 0x5acbbaf, 0x5acbbff, 0x5acbd42, 0x5acbd6b]:
    damaged = bytearray(target)
    damaged[va-base] ^= 1
    assert linked != damaged
print("rejected seven shifted destinations and five changed instructions")
(out/"linked.hex").write_text(linked.hex()+"\n", encoding="utf-8")
