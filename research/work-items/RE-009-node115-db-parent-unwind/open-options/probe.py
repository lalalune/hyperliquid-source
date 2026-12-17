"""RE-009 #3910. Run at repository root after make fde-index."""
from collections import defaultdict
import hashlib
from pathlib import Path
import re
import subprocess
import sys

if not __debug__:
    sys.exit("probe requires assertions; remove -O")

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
print("RE-009 #3910 Linux x86-64 #115", digest, sys.version.split()[0])
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def run(*args):
    return subprocess.check_output(args, text=True).splitlines()


for tool in ("objdump", "readelf"):
    print(run(tool, "--version")[0])
slots = {0x64df6f0: 0x1680500, 0x64df720: 0x167fa70, 0x64e0918: 0x64f06c0,
         0x64e0028: 0x15020f0, 0x64b0bd0: 0x57b96f0, 0x649dab8: 0x4e185f0}
slots = {f"{k:016x}": v for k, v in slots.items()}
memcpy = False
for line in run("readelf", "-rW", node):
    fields = line.split()
    if fields and fields[0] == "00000000064df508":
        print(line)
        memcpy = "memcpy@" in line
    if fields and fields[0] in slots:
        print(line)
        assert fields[2] == "R_X86_64_RELATIVE"
        assert slots.pop(fields[0]) == int(fields[3], 16)
assert memcpy and not slots

# Decode full extents, retaining only the slices involved in this decision.
caller = 0x51cf360
windows = {
    caller: [(0x51d0490, 0x51d04c5), (0x51d06db, 0x51d06e4)],
    0x57c4420: [(0x57c4429, 0x57c4499), (0x57c44d2, 0x57c4542)],
    0x4e33ef0: [(0x4e33f01, 0x4e33f89), (0x4e33fc2, 0x4e33feb)],
    0x1692890: [(0x1692890, 0x16928a4)],
    0x1680500: [(0x1680511, 0x1680546), (0x1680550, 0x1680585),
                (0x1680590, 0x16805b5), (0x1680652, 0x168067a)],
    0x167fa70: [(0x167fa81, 0x167fa95), (0x167fde0, 0x167fe01)],
    0x57b96f0: [(0x57b96f0, 0x57b975c)],
    0x4e185f0: [(0x4e185f0, 0x4e1865c)],
}
lines = {}
for row in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    lo, hi = row.split()[:2]
    start = int(lo, 16)
    if start not in windows:
        continue
    spans = windows.pop(start)
    print(row)
    pos = start
    for line in run("objdump", "-dw", "-Mintel", "--start-address="+lo,
                    "--stop-address="+hi, node):
        if "\t" not in line:
            continue
        pc, raw, op = line.partition(" <")[0].rstrip().split("\t", 2)
        va = int(pc.strip(" :"), 16)
        raw = bytes.fromhex(raw)
        assert va == pos
        pos += len(raw)
        show = any(a <= va < b for a, b in spans)
        if start == caller:
            lines[va] = raw, op
            show |= bool(re.search(r'\b(r14[db]?|[er]bp|bpl)\b|\[rsp\+0x7\]', op))
        if show:
            print(line.partition(" <")[0].rstrip())
    assert pos == int(hi, 16)
assert not windows

# Normal edges only. Calls fall through and preserve RBP, R14 and the
# caller's unaliased spill at +7. All explicit uses are printed above.
pred = defaultdict(set)
for pc, (raw, op) in lines.items():
    if op.startswith("j"):
        pred[int(op.split()[1], 16)].add(pc)
    if not op.startswith(("jmp", "ret", "ud2", "int3")):
        pred[pc + len(raw)].add(pc)


def check_defs(site, dest, expected):
    pending = [site]
    seen, found = set(), set()
    while pending:
        here = pending.pop()
        if here in seen:
            continue
        seen.add(here)
        assert pred[here], hex(here)
        for pc in pred[here]:
            op = lines[pc][1]
            if re.match(r'(?:mov\w*|lea|pop)\s+' + dest + r'(?:,|$)', op):
                found.add(pc)
            else:
                pending.append(pc)
    print(hex(site), dest, "reaching", *map(hex, sorted(found)))
    assert found == expected


assert pred[0x51d0499] == {0x51d0493, 0x51d06de}
reloads = {0x51cf719, 0x51cf9f7, 0x51cfac5, 0x51cfcfc}
saves = {0x51cf40d, 0x51cf4bc}
for pc in (0x51d0490, 0x51d06db):
    check_defs(pc, "r14[db]?", reloads | {0x51cf3d5})
for pc in sorted(reloads):
    check_defs(pc, r"BYTE PTR \[rsp\+0x7\]", saves)
    assert lines[pc][0].hex() == "440fb6742407"
for pc in sorted(saves):
    check_defs(pc, "r14[db]?", {0x51cf3d5})
    assert lines[pc][0].hex() == "4488742407"
check_defs(0x51d0499, "(?:rbp|ebp|bpl)", {0x51cf728, 0x51cfde6})


def check_control(code, template):
    assert code[0x51cf3d5].hex() == "440fb67623"
    for pc in (0x51cf728, 0x51cfde6):
        assert code[pc] == b"\x48\xbd" + (1 << 63).to_bytes(8, "little")
    for pc, branch, target in [(0x51d0490, 0x84, 0x51d06e4), (0x51d06db, 0x85, 0x51d0499)]:
        assert code[pc].hex() == "4584f6"
        jump = code[pc+3]
        assert jump[:2] == bytes([15, branch])
        assert pc + 9 + int.from_bytes(jump[2:], "little", signed=True) == target
    assert code[0x51d0499].hex() == "4889ac2488020000"
    assert template == b"\xc0\x18/hyperliquid_data/db_hub\0"


code = {pc: raw for pc, (raw, _) in lines.items()}
template = data[0x443e39:0x443e54]  # First PT_LOAD has p_vaddr == p_offset.
print("0x443e39", template)
check_control(code, template)
for pc, index in [(0x51cf3d5, 4), (0x51cf728, 9), (0x51cfde6, 9),
                  (0x51d0493, 1), (0x51d06de, 1), (0x443e39, 2)]:
    changed = bytearray(code.get(pc, template))
    changed[index] ^= 1
    try:
        check_control(code | {pc: changed}, changed if pc == 0x443e39 else template)
    except AssertionError:
        print("rejected bit flip", hex(pc), "+", index)
    else:
        raise ValueError(hex(pc))
