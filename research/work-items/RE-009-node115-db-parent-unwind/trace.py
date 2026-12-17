"""RE-009 #3910. Decode core hub exception edges from repository root."""
import hashlib
from pathlib import Path
import subprocess

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
print("Linux x86-64 #115 RE-009 #3910", digest)
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError("target")

for tool in ("objdump", "readelf"):
    print(subprocess.check_output([tool, "--version"], text=True).splitlines()[0])
slots = {f"{va:016x}" for va in
         (0x649d948, 0x64df6f0, 0x64df9f0, 0x64df4a0, 0x64df4c0, 0x64df6a0, 0x64e0028, 0x64e2100)}
for line in subprocess.check_output(["readelf", "-rW", node], text=True).splitlines():
    fields = line.split()
    if fields and fields[0] in slots:
        print(line)
        slots.remove(fields[0])
if slots:
    raise ValueError(slots)
print(data[0x4378d8:0x4378e8], data[0x649b950:0x649b960].hex(), data[0x918865:0x918890])
print(data[0x46e9bd:0x46e9e1])

base = 0x4e33ef0
windows = {
    base: [(0x4e33f01, 0x4e33f05), (0x4e33f81, 0x4e33f89), (0x4e33fbc, 0x4e33fec),
           (0x4e33ffd, 0x4e34005), (0x4e3401d, 0x4e34022), (0x4e3417e, 0x4e34184),
           (0x4e34189, 0x4e341da), (0x4e34222, 0x4e34227), (0x4e3423b, 0x4e34269),
           (0x4e34276, 0x4e342a5)],
    0x4e521d0: [(0x4e521d0, 0x4e521fd)],
    0x524daa0: [(0x524db0f, 0x524db16), (0x524db34, 0x524db51)],
    0x1680cab: [(0x1680cab, 0x1680cbf)],
}
calls = {}
for row in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    fields = row.split()
    start = int(fields[0], 16)
    if start not in windows:
        continue
    print(row)
    if start == base:
        lsda = int(fields[6], 16)
    spans = windows.pop(start)
    out = subprocess.check_output(["objdump", "-dw", "-Mintel", "--start-address="+fields[0],
                                   "--stop-address="+fields[1], node], text=True)
    for line in out.splitlines():
        if "\t" not in line:
            continue
        pc, raw, asm = line.split("\t", 2)
        va = int(pc.strip(" :"), 16)
        if any(lo <= va < hi for lo, hi in spans):
            print(line.partition(" <")[0].rstrip())
        if start == base and asm.startswith("call"):
            calls[va] = va + len(bytes.fromhex(raw)) - 1
if windows:
    raise ValueError(windows)

# Call site, landing pad, action index. Lookup uses the return PC minus one.
edges = {
    0x4e3417e: (0x4e34222, 0),  # Once
    0x4e33f81: (0x4e34255, 0), 0x4e33fbc: (0x4e34255, 0),
    0x4e341a8: (0x4e34255, 0),  # formatting failure
    0x4e33fdc: (0x4e3423b, 0), 0x4e3401d: (0x4e3423b, 0),
    0x4e341d4: (0x4e34240, 0),  # returned error, unwrap
    0x4e3424b: (0x4e3424f, 1), 0x4e3428c: (0x4e3429f, 1),
}


def decode(table):
    if table[:4] != bytes.fromhex("ff9b5901") or len(table[5:]) != table[4]:
        raise ValueError("unexpected LSDA encoding")
    stream = iter(table[5:])

    def uleb(first):
        value, shift = first & 127, 7
        while first & 128:
            first = next(stream)
            value |= (first & 127) << shift
            shift += 7
        return value

    rows = []
    for first in stream:
        lo = base + uleb(first)
        length = uleb(next(stream))
        pad = uleb(next(stream))
        rows.append((lo, lo + length, base + pad if pad else 0, uleb(next(stream))))
    for site, expected in edges.items():
        matches = [(pad, action) for lo, hi, pad, action in rows if lo <= calls[site] < hi]
        if matches != [expected]:
            raise ValueError(f"{site:x} got {matches}")
    return rows


table = data[lsda:lsda+5+data[lsda+4]]
print(hex(lsda), table.hex())
for lo, hi, pad, action in decode(table):
    print(f"[{lo:x},{hi:x}) -> {pad:x} action={action}")
for offset in (0x37c9cc, 0x37c9d1, 0x37c9ef, 0x37ca09, 0x37ca13):
    bad = bytearray(table)
    bad[offset-lsda] ^= 1
    try:
        decode(bad)
    except ValueError as error:
        print(f"rejected {offset:x}", error)
    else:
        raise RuntimeError(f"accepted {offset:x}")
