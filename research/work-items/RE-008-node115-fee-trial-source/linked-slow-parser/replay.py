"""RE-004 #3913. Compare linked trial parser bodies against pinned node115."""
import hashlib
from pathlib import Path
import runpy
import subprocess
import sys

parent = Path(__file__).resolve().parents[1]
api = runpy.run_path(str(parent / "wide-integer-rates/replay.py"))
target, decode, check = (api[k] for k in ("image", "decode", "require"))
binary = Path(sys.argv[1])
src = api["elf"]["Image"](binary.read_bytes())
src.sections = [s for s in src.sections if s["flags"] & 2]
tr, sr = target.relocs(), src.relocs()
names = {
    0x16876b0: "dec2fltdNt", 0x16822e0: "parse12parse_number",
    0x167c730: "lemire13compute_floatd", 0x167e8d0: "DecimalSeq5round",
    0x1681ea0: "17parse_decimal_seq", 0x167e4a0: "DecimalSeq10left_shift",
    0x167e6e0: "DecimalSeq11right_shift",
}
symbols = subprocess.check_output(["nm", "-S", binary], text=True).splitlines()

def symbol(key):
    row, = [s for s in symbols if key in s.split()[-1]]
    return tuple(int(v, 16) for v in row.split()[:2])

def sha(b):
    return hashlib.sha256(b).hexdigest()

def imports(path):
    lines = subprocess.check_output(["readelf", "-rW", path], text=True).splitlines()
    return {int(r[0], 16): r[4] for r in map(str.split, lines)
            if len(r) >= 5 and r[2] == "R_X86_64_GLOB_DAT"}

def ref(i):
    return i.address + i.size + int.from_bytes(i.bytes[-4:], "little", signed=True)

ti, si = imports("artifacts/node/115/hl-node"), imports(binary)
peers = {v: symbol(k)[0] for v, k in names.items()}
peers[0x16817e0] = symbol("16slice_index_fail")[0]
peers[0x1680cbf] = symbol("18panic_bounds_check")[0]
peers[0x46f8d0], size = symbol("17POWER_OF_FIVE_128")
check(size == 0x28b0, "power table")
width = {0x478ee8: 184, 0x459728: 8, 0x459010: 8, 0x4559c0: 16,
         0x458db8: 8, 0x46e6a0: 16, 0x46e7a5: 16, 0x46f8d0: size,
         0x46f332: 130, 0x46f3b4: 1308}
locations = {0x6407b70, 0x6407b40, 0x6407b28, 0x6407940, 0x6407928,
             0x6407b58, 0x6407958, 0x6407970}
seen = set()

def edge(a, b, log=False):
    if a in locations:
        loc = target.get(a, 24)
        check(loc == src.get(b, 24) and tr[a][0] == sr[b][0] == 8, "location")
        n = int.from_bytes(loc[8:16], "little")
        path = target.get(tr[a][1], n)
        check(path == src.get(sr[b][1], n), "path")
        if log:
            print("location", loc.hex(), hex(tr[a][1]), hex(sr[b][1]), path.decode())
    elif a in ti:
        check(ti[a] == si.get(b) and a in (0x64df750, 0x64df508), "import")
        if log:
            print("GLOB_DAT", ti[a])
    else:
        if a in tr:
            check(tr[a][0] == sr.get(b, (None,))[0] == 8, "slot")
            a, b = tr[a][1], sr[b][1]
            if log:
                print("RELATIVE", hex(a), hex(b))
        if a in peers:
            check(peers[a] == b, "callee")
        if a in width:
            raw = target.get(a, width[a])
            check(raw == src.get(b, width[a]), "constant")
            if log:
                print("data", hex(a), len(raw), sha(raw))
        else:
            check(a in peers, "unclassified")
    if log:
        seen.add(a)

_, action = decode(src, *symbol("node115_fee_trial5start"))
call, = [i for i in action if i.bytes[:2] == b"\xff\x15" and
         sr.get(ref(i), ())[:2] == (8, peers[0x16876b0])]
print("trial start", hex(call.address), call.bytes.hex(), hex(ref(call)), hex(peers[0x16876b0]))
bodies = api["capture"]([0x43099f0, *names], {}, {0x4309a48: 0x16876b0})
for va, key in names.items():
    start, size = symbol(key)
    raw = bodies[va]
    code, rows = decode(src, start, size)
    print(key, hex(start), size, sha(code), code.hex())
    check(size == len(raw), "extent")
    native = decode(target, va, size)[1]
    mask = set()
    for i, j in zip(native, rows, strict=True):
        check(i.size == j.size and i.address - va == j.address - start, "boundary")
        if "rip" in i.op_str or i.bytes[0] == 0xe8:
            check(i.bytes[:-4] == j.bytes[:-4], "opcode")
            a, b = ref(i), ref(j)
            print("disp32", hex(i.address), hex(j.address), i.bytes.hex(), j.bytes.hex(), hex(a), hex(b))
            edge(a, b, True)
            try:
                edge(a, b ^ 1)
            except (ValueError, KeyError):
                pass
            else:
                raise ValueError("shifted reference accepted")
            end = i.address - va + i.size
            mask.update(range(end - 4, end))
    def diff(data):
        return {n for n, (x, y) in enumerate(zip(data, raw, strict=True)) if x != y}
    delta = diff(code)
    check(not delta - mask, "body")
    changed = bytearray(code)
    changed[0] ^= 1
    check(0 in diff(changed) - mask, "opcode control")
    print("metrics va raw_equal size masked outside_diff rejected", hex(va),
          size-len(delta), size, len(mask), len(delta-mask), 1+len(mask)//4)
check((locations | width.keys()) <= seen, "data coverage")
