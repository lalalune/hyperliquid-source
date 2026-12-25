"""Compare the linked FromStr path against node #115, offline."""
import hashlib
import runpy
import subprocess
import sys
from pathlib import Path

api = runpy.run_path(str(Path(__file__).resolve().parents[1] / "wide-integer-rates/replay.py"))
require, decode = api["require"], api["decode"]
target = api["image"]
binary = Path(sys.argv[1])
source = api["elf"]["Image"](binary.read_bytes())
symbols = subprocess.check_output(["nm", "-S", str(binary)], text=True).splitlines()
tr, sr = target.relocs(), source.relocs()
# Non-allocated debug/string sections start at zero and overlap low VAs.
source.sections = [s for s in source.sections if s["flags"] & 2]

def symbol(name):
    row, = [s for s in symbols if name in s.split()[-1]]
    return tuple(int(x, 16) for x in row.split()[:2])

names = {
    0x16876b0: "dec2fltdNt", 0x16822e0: "parse12parse_number",
    0x167c730: "lemire13compute_floatd", 0x167e8d0: "DecimalSeq5round",
    0x1681ea0: "17parse_decimal_seq", 0x167e4a0: "DecimalSeq10left_shift",
    0x167e6e0: "DecimalSeq11right_shift",
}
bodies = api["capture"]([0x3c18390, 0x36a5540, 0x421e4e0, 0x43099f0,
                         0x5c44210, 0x5c43b40, 0x5c43970, 0x5c45b60, *names], {
    0x3c184d6: "call 0x36a5540", 0x3c184e9: "jne 0x3c1858c",
    0x3c185fe: "jmp 0x3c18623", 0x3c18623: "mov word ptr [rbx], cx",
    0x36a5577: "jne 0x36a5726", 0x36a55ed: "jne 0x36a5726",
    0x36a5663: "jne 0x36a5804", 0x36a56cf: "jne 0x36a5877",
    0x36a57df: "mov word ptr [rbx], ax", 0x421e50b: "jne 0x421e55e",
    0x421e5bb: "mov word ptr [rbx], ax", 0x5c442d8: "call 0x5c45b60",
    0x5c43b58: "call 0x5c43970", 0x5c439ad: "jmp 0x5c45b60",
    0x5c45b9e: "mov dword ptr [r14], 0", 0x4309a19: "cmp ebp, 6",
    0x4309a1c: "jne 0x4309a33", 0x4309a4e: "cmp byte ptr [rsp + 0x50], 1",
    0x4309a55: "mov word ptr [rbx], 0xb0", 0x4309a6a: "movabs rcx, 0x7fffffffffffffff",
    0x4309a77: "movabs rdx, 0x7ff0000000000000", 0x4309a84: "jge 0x4309b19",
    0x4309b19: "mov ax, 0xb0", 0x4309b83: "mov word ptr [rbx], ax",
}, {
    0x36a5567: 0x43099f0, 0x36a55dd: 0x43099f0, 0x36a5653: 0x43099f0,
    0x36a56bf: 0x421e4e0, 0x421e4fb: 0x43099f0, 0x4309a0f: 0x5c44210,
    0x4309a48: 0x16876b0,
})
peers = {va: symbol(name)[0] for va, name in names.items()}
peers[0x16817e0] = symbol("16slice_index_fail")[0]
peers[0x46f8d0], length = symbol("17POWER_OF_FIVE_128")
require(length == 0x28b0, "power table size")
_, action = decode(source, *symbol("node115_fee_trial5start"))
calls = [i for i in action if i.bytes[:2] == b"\xff\x15" and
         sr.get(api["slot"](i), ())[:2] == (8, peers[0x16876b0])]
require(len(calls) == 4, "unrolled parser calls")
for call in calls: api["show"](call)
print("source start fallback", hex(api["slot"](call)), hex(peers[0x16876b0]))
for i in action:
    if call.address <= i.address < call.address + 59:
        api["show"](i)

widths = {0x478ee8: 23*8, 0x459728: 8, 0x459010: 8, 0x4559c0: 16,
          0x458db8: 8, 0x46e6a0: 16, 0x46e7a5: 16, 0x46f8d0: length}

def digest(b):
    return hashlib.sha256(b).hexdigest()

def reference(i):
    return i.address + i.size + int.from_bytes(i.bytes[-4:], "little", signed=True)

def edge(i, j):
    a, b = reference(i), reference(j)
    print("disp32", hex(i.address), hex(j.address), i.bytes.hex(), j.bytes.hex(), hex(a), hex(b))
    if a == 0x6407b70:
        loc = target.get(a, 24)
        require(loc == source.get(b, 24), "panic location")
        require(tr[a][0] == sr[b][0] == 8, "location pointer")
        size = int.from_bytes(loc[8:16], "little")
        path = target.get(tr[a][1], size)
        require(path == source.get(sr[b][1], size), "panic path")
        print("location equal", loc.hex(), hex(tr[a][1]), hex(sr[b][1]), path.decode())
        return
    if a in tr:
        require(tr[a][0] == sr[b][0] == 8, "RELATIVE")
        a, b = tr[a][1], sr[b][1]
        print("RELATIVE", hex(a), hex(b))
    if a in peers:
        require(peers[a] == b, "destination")
    if a in widths:
        size = widths[a]
        raw = target.get(a, size)
        require(raw == source.get(b, size), "data")
        print("data equal", hex(a), size, digest(raw))
    else:
        require(a in peers, "unknown edge")

for va, name in names.items():
    start, size = symbol(name)
    t = bodies[va]
    s, rows = decode(source, start, size)
    print(name, hex(start), size, digest(s), s.hex())
    if len(t) != size:
        print("extent mismatch target/source", len(t), size)
        continue
    _, native = decode(target, va, len(t))
    require(len(native) == len(rows), "instruction count")
    mask = set()
    for i, j in zip(native, rows):
        require(i.size == j.size and i.address-va == j.address-start, "boundaries")
        if "rip" in i.op_str or i.bytes[0] == 0xe8:
            require(i.bytes[:-4] == j.bytes[:-4], "opcode")
            edge(i, j)
            end = i.address - va + i.size
            mask.update(range(end-4, end))
    def differences(code):
        return {n for n, (a, b) in enumerate(zip(t, code)) if a != b}
    delta = differences(s)
    require(not delta - mask, "non-displacement difference")
    changed = bytearray(s)
    changed[0] ^= 1
    require(0 in differences(changed) - mask, "opcode mutation")
    print("metrics target raw_equal size masked outside_diff mutation_rejected",
          hex(va), size-len(delta), size, len(mask), len(delta-mask), 1)
