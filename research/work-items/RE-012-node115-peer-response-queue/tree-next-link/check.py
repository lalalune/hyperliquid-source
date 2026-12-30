"""RE-012. Predict peer iterator bindings from a separate FDE and Rust Locations."""
import json
import re
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

if not __debug__:
    raise SystemExit("Run without -O")
here = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
elf = node.read_bytes()
base = 0x5135900


def run(*args):
    return subprocess.check_output(args, text=True)


def digest(data):
    return sha256(data).hexdigest()


def code(va, n):
    return elf[va - 4096:va - 4096 + n]


assert digest(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #115", digest(elf), sys.version.split()[0], run("rustc", "-V").strip(),
      run("objdump", "-v").splitlines()[0])
frames = run("readelf", "-wf", node)
for lo, hi in [(base, base + 548), (0x5acbae0, 0x5acbde6), (0x4e36790, 0x4e36a4e),
               (0x1680c10, 0x1680c29)]:
    match, = re.findall(f"^.*FDE .*pc={lo:016x}\\.\\.{hi:016x}$", frames, re.M)
    print(match)
dyn = run("readelf", "-Wr", node)


def relative(va):
    row, = re.findall(f"^{va:016x} .*R_X86_64_RELATIVE +[a-f0-9]+$", dyn, re.M)
    print(row)
    return int(row.split()[-1], 16)


def rip(va, prefix):
    data = code(va, len(prefix) + 4)
    assert data.startswith(prefix)
    return va + len(data) + int.from_bytes(data[-4:], "little", signed=True)


# Obtain a dictionary by source coordinates before reading the iterator.
locations = {}
slots = set()
for va in (0x4e36a30, 0x4e36a3f):
    print("sibling", hex(va), code(va, 15).hex())
    addr = rip(va, bytes.fromhex("488d3d"))
    slots.add(rip(va + 7, bytes.fromhex("ff15")))
    assert code(va + 13, 2) == b"\x0f\x0b"
    path = relative(addr)
    record = elf[addr - 8192:addr - 8192 + 24]
    size, = struct.unpack_from("<Q", record, 8)
    locations[record, elf[path:path + size]] = addr
slot, = slots
helper = relative(slot)
assert helper == 0x1680c10
packet = here.parents[1] / "RE-002-node115-sysroot-call-link"
witness = (packet / "linked-code.bin").read_bytes()[3129:3154]
assert digest(witness) == "6c62896561a5c8454ceb1945a882a798dcaefe52e78852cbbfee08835a16a81e"
assert code(helper, 25) == witness
msg = rip(helper + 7, bytes.fromhex("488d3d"))
assert elf[msg:msg + 43] == b"called `Option::unwrap()` on a `None` value"
assert relative(rip(helper + 19, bytes.fromhex("ff15"))) == 0x1680e60
print("unwrap_failed", witness.hex(), hex(msg), elf[msg:msg + 43])
for va, branch in [(0x5acbb63, "7416"), (0x5acbcc3, "0f84ba000000")]:
    assert rip(va, b"\xe8") == base
    tail = bytes.fromhex("4885c0" + branch + "807a0801")
    assert code(va + 5, len(tail)) == tail
    print("consumer", hex(va), code(va, 5 + len(tail)).hex())


def build(root):
    sections = {}
    fields = {}
    symbols = {}
    for obj in sorted((Path(root) / "child-3").glob("probe.probe.*rcgu.o")):
        data = obj.read_bytes()
        for line in run("objdump", "-h", obj).splitlines():
            cols = line.split()
            if cols and cols[0].isdigit():
                start = int(cols[5], 16)
                sections[obj, cols[1]] = data[start:start + int(cols[2], 16)]
        for line in run("objdump", "-t", obj).splitlines():
            cols = line.split()
            if len(cols) >= 6 and cols[2] == "O" and cols[-1].startswith("anon."):
                symbols[cols[-1]] = (obj, cols[3], int(cols[0], 16))
        for block in run("objdump", "-r", obj).split("RELOCATION RECORDS FOR [")[1:]:
            name, rows = block.split("]:\n", 1)
            fields[obj, name] = [l.split() for l in rows.split("\n\n")[0].splitlines()[1:] if l.strip()]
    key, = [k for k, b in sections.items() if len(b) == 548 and "btree..map..Iter" in k[1]
            and "4next" in k[1] and k[1].startswith(".text.")]
    print(key[0].name, key[1])
    raw = sections[key]
    assert digest(raw) == "0e708983d4910a4bfd6b3d86e6fae6cb1183482195c0613d476c9c42f2ac64c9"
    placements = {}
    for pos, kind, value in fields[key]:
        symbol, addend = value.split("-")
        off = int(pos, 16)
        assert int(addend, 16) == 4 and raw[off:off + 4] == bytes(4)
        if kind == "R_X86_64_PC32":
            obj, name, start = symbols[symbol]
            assert start == 0
            record = sections[obj, name]
            (zero, ref, file_symbol), = fields[obj, name]
            assert int(zero, 16) == 0 and ref == "R_X86_64_64"
            src, sec, origin = symbols[file_symbol]
            length, line, col = struct.unpack_from("<QII", record, 8)
            path = sections[src, sec][origin:origin + length]
            addr = locations[record, path]
            print(record.hex(), path.decode(), line, col)
        else:
            assert kind == "R_X86_64_GOTPCREL" and symbol.endswith("6option13unwrap_failed")
            addr = slot
        print(pos, kind, value, hex(addr))
        placements[off] = addr
    assert sorted(placements) == [521, 527, 536, 542]
    return raw, placements


assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
raw, places = build(sys.argv[1])
assert build(sys.argv[2]) == (raw, places)


def link(mapping):
    body = bytearray(raw)
    for off, addr in mapping.items():
        struct.pack_into("<i", body, off, addr - base - off - 4)
    return body


linked = link(places)
target = code(base, 548)
assert linked == target
for off, addr in places.items():
    assert link(places | {off: addr + 1}) != target
assert link(places | {521: places[536], 536: places[521]}) != target
assert bytes([linked[0] ^ 1]) + linked[1:] != target
print("Rejected four shifted addresses, swapped diagnostics and changed prologue")
for name, body in [("raw", raw), ("linked", linked), ("target", target)]:
    print(name, digest(body), sum(a == b for a, b in zip(body, target, strict=True)), "/548", body.hex())
output = here / "linked.hex"
if output.exists():
    assert bytes.fromhex(output.read_text(encoding="utf-8")) == linked
else:
    output.write_text(linked.hex() + "\n", encoding="utf-8")
