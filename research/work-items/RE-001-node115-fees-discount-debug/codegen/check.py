"""RE-001 #3913. Run from repository root after make fde-index."""
from hashlib import sha256
from pathlib import Path
import platform
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
FLAGS = "rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -C lto=thin -C save-temps probe.rs"


def digest(data):
    return sha256(data).hexdigest()


def output(*cmd):
    return subprocess.check_output(cmd, text=True)


def build(src, folder):
    folder.mkdir()
    (folder / "probe.rs").write_text(src)
    subprocess.run(FLAGS.split(), cwd=folder, check=True)
    obj, = folder.glob("probe.probe*.rcgu.o")
    data = obj.read_bytes()
    headers = output("objdump", "-h", obj).splitlines()
    records = output("objdump", "-r", obj)

    def read(key):
        row, = (line.split() for line in headers if key in line)
        start = int(row[5], 16)
        body = data[start:start + int(row[2], 16)]
        block = records.split(f"RELOCATION RECORDS FOR [{row[1]}]:\n")[1].split("\n\n")[0]
        rels = []
        for line in block.splitlines()[1:]:
            off, kind, value = line.split()
            sym, add = value.rsplit("-", 1)
            rels.append((int(off, 16), kind, sym, -int(add, 16)))
        return row[1], body, rels

    return read


def check_data(folder, outer, inner):
    # Resolve local constants and imported core objects in the two ThinLTO units.
    for unit, refs in [
        ("probe", [(outer[2][0], 0x459050, 8), (inner[2][0], 0x450180, 16),
                   (inner[2][1], 0x459298, 8), (inner[2][2], 0x459b50, 8)]),
        ("core", [(outer[2][1], 0x46e7c4, 1), (outer[2][3], 0x46e7c5, 2),
                  (outer[2][4], 0x64078f8, 24), (outer[2][6], 0x46e7c2, 2),
                  (outer[2][7], 0x46e84d, 1)]),
    ]:
        obj, = folder.glob(f"probe.{unit}*.rcgu.o")
        data = obj.read_bytes()
        symbols = output("objdump", "-t", obj).replace(".hidden ", "").splitlines()
        sections = output("objdump", "-h", obj).splitlines()
        for (_, _, sym, _), va, length in refs:
            row, = (line.split() for line in symbols if line.endswith(" " + sym))
            section = row[-3]
            header, = (line.split() for line in sections if line.split()[1:2] == [section])
            offset = int(row[0], 16)
            if not (offset + length <= int(header[2], 16)):
                raise AssertionError()
            start = int(header[5], 16) + offset
            pos = va - (8192 if va == 0x64078f8 else 0)
            if not (data[start:start+length] == elf[pos:pos+length]):
                raise AssertionError()
            print(unit, hex(va), data[start:start+length].hex())
            if va == 0x64078f8:
                block = output("objdump", "-r", obj).split(f"RELOCATION RECORDS FOR [{section}]:\n")[1]
                methods = block.split("\n\n")[0].splitlines()[1:]
                if not (len(methods) == 3):
                    raise AssertionError()
                for i, line in enumerate(methods):
                    off, kind, name = line.split()
                    if not (int(off, 16) == 24 + 8*i and kind == "R_X86_64_64"):
                        raise AssertionError()
                    if not ("PadAdapter" in name):
                        raise AssertionError()
                    print(line)


def place(body, va, rels, destinations):
    result = bytearray(body)
    for (off, _, _, add), dest in zip(rels, destinations, strict=True):
        if not (body[off:off+4] == bytes(4)):
            raise AssertionError()
        struct.pack_into("<i", result, off, dest + add - (va + off))
    return result


def compare(section, va, size, offsets, calls, destinations):
    name, body, rels = section
    if not (len(body) == size and (va, size) in fdes):
        raise AssertionError()
    if not ([r[0] for r in rels] == offsets):
        raise AssertionError()
    for off, kind, sym, add in rels:
        if not (kind == ("R_X86_64_PLT32" if off in calls else "R_X86_64_PC32")):
            raise AssertionError()
        if not (add == (-5 if off == 0x33 else -4)):
            raise AssertionError()
        print(hex(off), kind, sym, add)
    target = elf[va-4096:va-4096+size]
    placed = place(body, va, rels, destinations)
    print(name, hex(va), size, "raw", digest(body), "target", digest(target))
    print("equal bytes raw", sum(a == b for a, b in zip(body, target, strict=True)),
          "placed", sum(a == b for a, b in zip(placed, target, strict=True)))
    if not (placed == target):
        raise AssertionError()
    for i in range(len(rels)):
        shifted = destinations.copy()
        shifted[i] += 8
        if not (place(body, va, rels, shifted) != target):
            raise AssertionError()
    if not (place(bytes([body[0] ^ 1]) + body[1:], va, rels, destinations) != target):
        raise AssertionError()
    print("rejected", len(rels), "destination shifts and opcode flip")


if not __debug__:
    raise RuntimeError("checks require assertions")
print("RE-001 #3913 python3", HERE.relative_to(Path.cwd()) / "check.py")
print(platform.system(), platform.machine(), platform.python_version())
print(output("rustc", "+1.95.0", "-V").strip(), output("objdump", "--version").splitlines()[0])
print(FLAGS)
elf = Path("artifacts/node/115/hl-node").read_bytes()
if not (digest(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("node115", digest(elf))
index = Path("work/index/node-115-fde.tsv").read_bytes()
if not (digest(index) == "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447"):
    raise AssertionError()
fdes = {(int(r[0], 16), int(r[2])) for r in map(bytes.split, index.splitlines()[1:])}
# Field-name and vtable RIP operands in ValidateCrossSupportAddArgs::fmt.
for operand, dest in [(0x36ccdbe, 0x79dc9e), (0x36cccbd, 0x646a1e0)]:
    if not (operand + 4 + struct.unpack_from("<i", elf, operand - 4096)[0] == dest):
        raise AssertionError()
if not (elf[0x79dc9e:0x79dc9e+18] == b"max_stake_discount"):
    raise AssertionError()
if not ((0x646a1e0 + 24, 8, 0x3713980) in struct.iter_unpack("<QQq", elf[0x6be8:0x6be8+0x163cc8])):
    raise AssertionError()
print("max_stake_discount 0x79dc9e vtable 0x646a1e0 RELATIVE +24 -> 0x3713980")
src = (HERE / "discount.rs").read_text()
baseline = src[src.index("#[derive"):].replace("Discount(Rate)", "Discount(f64)").replace(
    "Discount(Rate(value))", "Discount(value)")
if not (digest(baseline.encode()) == "2626c5c9415d85469d9789d34fcd57a7c6d86c9438a6f9089cdab9269ef97892"):
    raise AssertionError()
with tempfile.TemporaryDirectory(dir="work") as tmp:
    for label, source, size in [("baseline", baseline, 573),
                                ("owned", src.replace("for &Rate", "for Rate"), 295),
                                ("borrowed", src, 293)]:
        read = build(source, Path(tmp) / label)
        outer = read("probe..Discount")
        print(label, len(outer[1]), digest(outer[1]), "relocations", [hex(r[0]) for r in outer[2]])
        if not (len(outer[1]) == size):
            raise AssertionError()
    inner = read("probe..Rate")
    check_data(Path(tmp) / "borrowed", outer, inner)
    native = read("$RF$T$u20$as$u20$core..fmt..Debug")
    if not (inner[1] == native[1]):
        raise AssertionError()
    if not ([r[2] for r in outer[2] if r[1] == "R_X86_64_PLT32"] == [inner[0]] * 2):
        raise AssertionError()
    print("borrowed helper identical to &f64 object code")
    compare(outer, 0x3713980, 293, [35, 82, 110, 137, 203, 223, 248, 271], {110, 223},
            [0x459050, 0x46e7c4, 0x46dc810, 0x46e7c5, 0x64078f8, 0x46dc810, 0x46e7c2, 0x46e84d])
    compare(inner, 0x46dc810, 127, [25, 37, 51, 89, 107, 123], {89, 107, 123},
            [0x450180, 0x459298, 0x459b50, 0x167c040, 0x167bc20, 0x167c360])
