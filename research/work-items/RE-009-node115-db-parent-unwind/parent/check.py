"""RE-009 #3910. Check one hub cleanup path from the pinned ELF."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from
from subprocess import check_output
import platform

node = Path("artifacts/node/115/hl-node")
elf = bytearray(node.read_bytes())
digest = sha256(elf).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError("wrong target")
print("RE-009 #3910 Linux x86-64 #115", digest)
print("Python", platform.python_version())
print(check_output(["objdump", "--version"], text=True).splitlines()[0])

# Header-derived .text VA minus file offset = 0x1000. LSDA and RELA map 1:1.
windows = {
    0x4e33ef0: [(0x4e33fca, 0x4e33feb), (0x4e341b0, 0x4e341da),
                (0x4e34240, 0x4e3424f), (0x4e34276, 0x4e34291)],
    0x15020f0: [(0x1502169, 0x15021c2)],
    0x1500b90: [(0x1500b90, 0x1500be8)],
    0x150d950: [(0x150d950, 0x150d97c)],
    0x14cbdd0: [(0x14cbdd0, 0x14cbe20)],
    0x14cc590: [(0x14cc590, 0x14cc60c)],
    0x14cb790: [(0x14cb790, 0x14cb7d2)],
}
for row in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
    fields = row.split()
    start = int(fields[0], 16)
    if start not in windows:
        continue
    if start == 0x4e33ef0 and fields[6] != "0x37c9c4":
        raise ValueError("hub LSDA")
    print(row)
    spans = windows.pop(start)
    out = check_output(["objdump", "-dw", "-Mintel", "--start-address="+fields[0],
                        "--stop-address="+fields[1], node], text=True)
    for line in out.splitlines():
        if "\t" in line and any(a <= int(line.split(":")[0], 16) < b for a, b in spans):
            print(line.partition(" <")[0].rstrip())
if windows:
    raise ValueError(windows)


def require(actual, expected, label):
    if actual != expected:
        raise ValueError(label)


def unwrap_pad():
    # LSDA has omitted LPStart, indirect type table, ULEB128 call sites.
    at = 0x37c9c4
    require(elf[at:at+4], bytes.fromhex("ff9b5901"), "LSDA encoding")
    stream = iter(elf[at+5:at+5+elf[at+4]])

    def uleb(first):
        result, shift = first & 127, 7
        while first & 128:
            first = next(stream)
            result |= (first & 127) << shift
            shift += 7
        return result

    matches = []
    for first in stream:
        lo = 0x4e33ef0 + uleb(first)
        length, pad, action = [uleb(next(stream)) for _ in range(3)]
        if lo <= 0x4e341da - 1 < lo + length:
            matches.append((lo, lo + length, 0x4e33ef0 + pad, action))
    return matches


def verify():
    # Independent of disassembler text. Signed RIP displacement follows opcode.
    def code(pc, pattern):
        raw = bytes.fromhex(pattern)
        require(elf[pc-4096:pc-4096+len(raw)], raw, hex(pc))
        return pc + len(raw)

    def dest(pc, prefix):
        at = code(pc, prefix)
        return at + 4 + unpack_from("<i", elf, at-4096)[0]

    table = dest(0x14cc595, "488d05")
    require(table, 0x63fa198, "table LEA")
    slots = {dest(0x4e33fdc, "ff15"): 0x15020f0,
             dest(0x150219a, "ff15"): 0x5c8f4c0,
             dest(0x14cc5d0, "ff15"): 0x6355830,
             0x64df6a0: 0x1680c30, table: 0x14cb790, dest(0x14cb7cc, "ff25"): 0x635de30}
    require(len(slots), 6, "slot alias")
    for i, (slot, kind, target) in enumerate(iter_unpack("<QQq", elf[0x6be8:0x16a8b0])):
        if slot in slots:
            require((kind, target), (8, slots.pop(slot)), hex(slot))
            if slot == table:
                addend = 0x6be8 + 24*i + 16
    require(slots, {}, "missing RELATIVE")
    code(0x15021a0, "4885c0750a")
    require(dest(0x15021b5, "e8"), 0x1500b90, "wrapper")
    require(dest(0x1500bcd, "e8"), 0x150d950, "format")
    code(0x150d956, "f6c2017521")
    require(dest(0x150d971, "e8"), 0x14cbdd0, "owned")
    require(dest(0x14cbe11, "e8"), 0x14cc590, "allocate")
    code(0x1500bd2, "4889c3488d7c2408")
    require(dest(0x1500bda, "e8"), 0x150c590, "source drop")
    code(0x1500bdf, "4889d84883c4305bc3")
    code(0x15021ba, "4883c4785b415ec3")
    code(0x14cc5cb, "bf50000000")
    code(0x14cc59c, "48890424")
    code(0x14cc5e4, "0f100424")
    code(0x14cc603, "0f1100")
    require(dest(0x4e33fe2, "4885c00f85"), 0x4e341b0, "unwrap")
    code(0x4e341b0, "4889442428")
    require(dest(0x4e341d4, "ff15"), 0x64df6a0, "unwrap slot")
    require(unwrap_pad(), [(0x4e341b5, 0x4e341da, 0x4e34240, 0)], "unwrap pad")
    code(0x4e34243, "488b7c2428488b07ff10eb27")
    return addend


offset = verify()
print("LSDA", elf[0x37c9c4:0x37ca1b].hex())
for row in unwrap_pad():
    print("unwrap row", *(hex(field) for field in row))
print(f"slot 63fa198 RELATIVE addend at file {offset:x} -> 14cb790")
for pos in (offset, 0x14cc605-4096, 0x15021a3-4096, 0x1500be1-4096, 0x37c9ef, 0x4e3424c-4096):
    elf[pos] ^= 1
    try:
        verify()
    except ValueError as error:
        print(f"rejected file {pos:x} at {error}")
    else:
        raise RuntimeError("missed corruption")
    elf[pos] ^= 1
verify()
