"""RE-009 #3923. Join daily maintenance RIP references, RELATIVE slots and cleanup."""
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = sha256(data).hexdigest()
require(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "digest")
print("RE-009 #3923 Linux x86-64 #115", digest)
rel = {}
for row in subprocess.check_output(["readelf", "-Wr", node], text=True).splitlines():
    f = row.split()
    if len(f) == 4 and f[2] == "R_X86_64_RELATIVE":
        rel[int(f[0], 16)] = int(f[3], 16)


def decode(start, end):
    lines = subprocess.check_output(["objdump", "-wdMintel", "--start-address="+hex(start),
                                     "--stop-address="+hex(end), node], text=True)
    pc = start
    for line in lines.splitlines():
        if not re.match(r"\s*[0-9a-f]+:", line):
            continue
        addr, raw, asm = line.split("\t", 2)
        require(int(addr[:-1], 16) == pc and "(bad)" not in asm and ".byte" not in asm, line)
        ins[pc] = (raw.strip(), " ".join(asm.split(" <")[0].split()))
        pc += len(bytes.fromhex(raw))
    require(pc == end, "incomplete decode")


ins = {}
archive, prune, task = 0x38c40f0, 0x38c56f0, 0x4d98c40
for start, end in [(archive, 0x38c51ee), (prune, 0x38c6589), (task, 0x4d98f80),
                   (0x5c87d61, 0x5c87d69), (0x5c87e3c, 0x5c87e47),
                   (0x155fd80, 0x155fdbb), (0x1568de0, 0x1568e71),
                   (0x1569609, 0x1569619), (0x1569663, 0x156967c),
                   (0x5c9a541, 0x5c9a562), (0x4df96b0, 0x4df972c), (0x38eb3a0, 0x38eb40e)]:
    decode(start, end)

refs = {pc: int(s.split("# ")[1], 16) for pc, (_, s) in ins.items() if "# " in s}
cell, other = 0x64f01c0, 0x64f0190
sites = [(0x4d98e09, 0x4d98ee8, 0x4d98f1d, 0x4d98e17, cell),
         (0x38c6163, 0x38c644d, 0x38c6488, 0x38c617a, cell),
         (0x38c451d, 0x38c4f6e, 0x38c4fa9, 0x38c452b, other),
         (0x38c467c, 0x38c4f28, 0x38c4f63, 0x38c468a, other)]


def check(x, slots):
    for test, cold, call, join, base in sites:
        require(x[test] == base+24 and x[cold] == base, "cell/state")
        require(ins[join-6][1] == f"jne {cold:x}", "cold edge")
        require([v for k, v in x.items() if cold <= k <= call] ==
                [base, base+24, 0x63fe250, 0x63fe278, 0x64df9f0], "force arguments")
        require(ins[call+(15 if call == 0x38c6488 else 6)][1] == f"jmp {join:x}", "join")
    for base in (cell, other):
        hits = sorted(k for k, v in x.items() if base <= v < base+28)
        require(len(hits) == (8 if base == other else 6), "extra reference")
        require([k for k in hits if base < x[k] < base+24] ==
                ([] if base == cell else [0x38c452b, 0x38c468a]), "payload read")
    require(slots[cell] == 0x1568de0 and slots[other] == 0x15689d0, "initializer")
    require(slots[x[0x4d98f1d]] == 0x5c87d50 and slots[x[0x4d98f05]+32] == 0x155fd80,
            "callback")
    require(slots[x[0x4d98cab]] == archive and slots[x[0x4d98e7d]] == prune, "daily calls")
    require(slots[x[0x1568e18]] == 0x5c9a530 and slots[x[0x1568e6b]] == 0x5caa830, "argv")


check(refs, rel)
for addr in (cell, other):
    print(hex(addr), data[addr-0x3000:addr-0x3000+28].hex())
for addr in (0x63fe278, 0x63fe3a8):
    n, line, col = struct.unpack_from("<QII", data, addr-0x2000+8)
    print(hex(addr), hex(rel[addr]), data[rel[addr]:rel[addr]+n], line, col)
for pc, n in [(0x1569663, 37), (0x38c453a, 49), (0x38c4699, 31)]:
    print(hex(refs[pc]), data[refs[pc]:refs[pc]+n])
for slot in (0x64e9540, 0x64e9550, cell, other, 0x64df9f0, 0x63fe270,
             0x64e1290, 0x64e1298, 0x64df4a0, 0x64e6ec8):
    print("RELATIVE", hex(slot), hex(rel[slot]))

# Selected ULEB call-site records from the two FDE-linked LSDA tables.
def cleanup(raw, base, call, pad):
    values = []
    value = shift = 0
    for byte in raw:
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            values.append(value)
            value = shift = 0
    start, size, landing, action = values
    require(base+start <= call and call+6 <= base+start+size and
            base+landing == pad and action == 0, "cleanup")


for offset, base, call, pad in [(0x376181, task, 0x4d98f1d, 0x4d98f28),
                                 (0x2d0466, prune, 0x38c6488, 0x38c64bf)]:
    raw = data[offset:offset+6]
    cleanup(raw, base, call, pad)
    print("LSDA", hex(offset), raw.hex(), hex(call), "->", hex(pad))
    try:
        cleanup(raw[:3]+bytes([raw[3]^1])+raw[4:], base, call, pad)
    except ValueError as error:
        require(str(error) == "cleanup", "unexpected rejection")
        print("rejected landing bit flip", hex(offset+3))
    else:
        raise SystemExit("accepted wrong landing")

for table, key, wrong, reason in [(refs, 0x4d98ee8, other, "cell/state"),
                                  (refs, 0x38c6163, other+24, "cell/state"),
                                  (refs, 0x38c452b, cell+8, "extra reference"),
                                  (rel, cell, rel[other], "initializer"),
                                  (rel, 0x63fe270, rel[0x63fe268], "callback")]:
    altered = table | {key: wrong}
    try:
        if table is refs:
            check(altered, rel)
        else:
            check(refs, altered)
    except ValueError as error:
        require(str(error) == reason, "unexpected rejection")
        print("rejected", reason, hex(key), "->", hex(wrong))
    else:
        raise SystemExit("accepted corrupt record")

# Selected instructions only. Keep the original instruction bytes.
windows = [(0x1569609, 0x156967c), (0x5c87d61, 0x5c87e47),
           (0x4d98ca1, 0x4d98cbe), (0x4d98d4a, 0x4d98d51), (0x4d98df6, 0x4d98e26),
           (0x4d98e74, 0x4d98e83), (0x4d98ee8, 0x4d98f35), (0x4d98f5c, 0x4d98f7a),
           (0x38c6151, 0x38c6193), (0x38c644d, 0x38c649c), (0x38c64bf, 0x38c64c9),
           (0x38c652d, 0x38c653f), (0x38c451d, 0x38c4541), (0x38c467c, 0x38c46a0),
           (0x38c4f28, 0x38c4f6e), (0x155fd85, 0x155fdb5)]
pins = {0x4d98e2a, 0x4d98e40, 0x4d98e59, 0x4df96cd, 0x4df96e0, 0x4df96f9, 0x4df971c,
        0x38eb3bd, 0x38eb3d0, 0x38eb3e9, 0x38eb408, 0x1568df1, 0x1568e18, 0x1568e6b,
        0x5c9a541, 0x5c9a55b, 0x38c4f6e, 0x38c4f8a, 0x38c4f91, 0x38c4fa9, 0x38c4faf, 0x38c4f98, 0x38c4fa4}
require(pins <= ins.keys(), "missing instruction")
for pc, (raw, asm) in ins.items():
    if pc in pins or any(a <= pc < b for a, b in windows):
        print(f"{pc:x} {raw}  {asm}")
