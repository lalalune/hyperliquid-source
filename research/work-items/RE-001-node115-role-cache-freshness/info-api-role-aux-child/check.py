"""RE-012 paired row-child and unwind-helper reconstruction."""
import sys
import struct
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/"info-api-role-aux-buffers"))
from compare import compare, run, frames, rel, edge, record, section, cfi, elf, text, sha

base, helper, slot = 0x4e50d90, 0x4e514a0, 0x64e10a0
record(frames, 0x4e511c0, 0x4e5127c)
for address, op in [(0x4e5122b, "e8"), (0x4e5124e, "e9"), (0x4e51269, "e8")]:
    edge(address, op, base)
record(frames, 0x4e507b0, 0x4e50885)
edge(0x4e50da4, "e8", 0x4e507b0)
edge(0x4e50dc4, "ff15", slot)
edge(0x4e50e07, "e8", helper)
edge(0x4e514a7, "ff15", slot)
line, = [s for s in rel.splitlines() if s.startswith(f"{slot:016x} ")]
print(line)
if not (line.split()[2:] == ["R_X86_64_RELATIVE", "1570bf0"]):
    raise AssertionError()
record(frames, 0x1570bf0, 0x1570d4b)
free = ("_rjem_sdallocx", 0x64df4a0)
guard = r"\.text\._ZN4core3ptr33drop_in_place\$LT\$child\.\.Guard\$GT\$17h[0-9a-f]{16}E"
compare(here/"child.rs", base, 0x4e50e33,
        [(21, r"\.text\._ZN5child7dispose17h[0-9a-f]{16}E", 0x4e507b0),
         (41, *free), (54, "notify", slot), (79, *free), (108, *free),
         (120, guard, helper), (128, ".*16panic_in_cleanup", 0x64df4c0),
         (151, *free), (159, "_Unwind_Resume", 0x63f0a50)],
        ("guard: Guard", "guard: ManuallyDrop<Guard>"))

# Bind to the very section referenced by the child, including the unwind FDE.
tf = record(frames, helper, 0x4e514ef)
p = 0xca6ed8 + int(tf.split()[0], 16) + 17
lsda = p + struct.unpack_from("<i", elf, p)[0]
if not (elf[p-1] == 4):
    raise AssertionError()
target = text(helper, 79)
print("guard", sha(target), target.hex(), cfi(tf))
builds = []
for root in map(Path, sys.argv[1:]):
    out = root/"child"
    obj = out/"release.o"
    rows = run("readelf", "-rW", obj)
    parent = rows.split("'.rela.text.release'")[1].split("\n\n")[0]
    name, = [s.split()[4][6:] for s in parent.splitlines() if s.startswith("0000000000000078 ")]
    raw = section(obj, ".text."+name, out)
    data = section(obj, ".gcc_except_table."+name, out)
    print("helper raw", sha(raw), raw.hex(), "LSDA", hex(lsda), data.hex())
    if not (len(raw) == 79 and data == elf[lsda:lsda+len(data)]):
        raise AssertionError()
    sf = record(run("readelf", "-wf", obj), 0, 79)
    if not (cfi(tf) == cfi(sf)):
        raise AssertionError()
    for delta, kind in [(8, ".text."), (17, ".gcc_except_table.")]:
        line, = [s for s in rows.splitlines() if s.endswith(" "+kind+name+" + 0")]
        print(line)
        if not (int(line.split()[0], 16) == int(sf.split()[0], 16)+delta):
            raise AssertionError()
    fields = rows.split("'.rela.text."+name+"'")[1].split("\n\n")[0].splitlines()[2:]
    placed = bytearray(raw)
    for line, (offset, sym, dest) in zip(fields, [(9, "notify", slot), (36, *free),
            (67, *free), (75, "_Unwind_Resume", 0x63f0a50)], strict=True):
        print(line, "=>", hex(dest))
        at, _, kind, _, symbol, sign, add = line.split()
        if not (kind == ("R_X86_64_PLT32" if offset == 75 else "R_X86_64_GOTPCREL")):
            raise AssertionError()
        if not (int(at, 16) == offset and symbol == sym and sign+add == "-4"):
            raise AssertionError()
        if not (not any(raw[offset:offset+4])):
            raise AssertionError()
        struct.pack_into("<i", placed, offset, dest-4-helper-offset)
    print("helper placed", sha(placed), placed.hex())
    if not (placed == target):
        raise AssertionError()
    print("raw/placed/total", sum(a==b for a,b in zip(raw,target)), 79, 79)
    for pos in range(len(raw)):
        bad = placed.copy()
        bad[pos] ^= 1
        if not (bad != target):
            raise AssertionError()
    print("rejected bit changes", len(raw))
    builds.append((raw,data))
if not (len(builds) == 2 and builds[0] == builds[1]):
    raise AssertionError()
