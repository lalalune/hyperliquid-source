"""Compare complete synthetic level prefixes to an ELF branch model."""
import itertools
import struct
import subprocess
import sys
from collections import Counter

import book_insert_ring_115 as b
import capstone

image = b.load_image()
print(b.SHA256)
lo, hi = image.exact_fde(0x518e690)
assert hi == 0x518f039
pos = image.offset(lo)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ops = list(decoder.disasm(image.blob[pos:pos+hi-lo], lo))
assert ops[-1].address + ops[-1].size == hi
for i in ops:
    if i.address < 0x518e6eb or i.address >= 0x518ec00:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
for addr in (0x5911929, 0x5911bc9, 0x58e1a59):
    at = image.offset(addr)
    raw = image.blob[at:at+5]
    print(hex(addr), raw.hex())
    assert raw[0] == 232 and addr+5+struct.unpack("<i", raw[1:])[0] == lo
print([r for r in image.relocations() if r[0] in (0x64df4a0, 0x64e1890)])

M = 2**64-1
TREE = 1 << 63
pack = struct.pack


def oracle(words, slots, delay, mutant=""):
    event = (0, 0, 0, 0)
    # Start, first-copy and continuation branches are distinct.
    state = "entry" if words[4] & 0xffffffff == 1 else "ring"
    while state in ("entry", "loop"):
        idx = words[5]
        next_state = "ring" if state == "entry" else "release"
        if idx >= 4 or slots[idx][0] == 2:
            words[4] = 0
            state = next_state
            break
        _, link, target, value = slots[idx]
        total = value + delay
        bound = total & M if mutant == "wrap" else min(M, total)
        if 1000 < bound:
            state = next_state
            break
        words[4:6] = [link, target]
        follow = link == 1 if state == "entry" or mutant == "one" else link != 0
        state = "loop" if follow else "release"
    if state == "release":
        cap, ptr, height, size = words[10:]
        if cap == TREE:
            event = (3, ptr, height if ptr else 0, size if ptr else 0)
        elif cap:
            event = (2, ptr, (cap << 3)*3 & M, 0)
        else:
            event = (1, 0, 0, 0)
        words[8:] = [0, 0, 0, 8, 0, 0]
    return pack("<14QB4Q", *words, int(words[9] != 0), *event)


data = bytearray()
expected = bytearray()
wrong = Counter()
for flag, idx, tag, a, c, value, later, delay, next_idx, length, desc in itertools.product(
        [0, 1, 2, 2**32+1], [0, 4, M], [2, 3], [0, 1, 2], [0, 1, 7],
        [999, 1000, M], [999, 1001], [0, 1], [1, 4], [0, 3],
        [(0,8,0,0), (7,48,0,4), (TREE,0,23,31), (TREE,88,2,51)]):
    words = [11,12,13,14,flag,idx,9,240,8,length,*desc]
    slots = [(tag,a,next_idx,value), (0,c,2,later), (0,1,3,999), (2,0,4,999)]
    data.extend(pack("<14Q", *words))
    for slot in slots:
        data.extend(pack("<I12xQQ152xQ80x", *slot))
    data.extend(pack("<IIId", (1970 << 13)+16, 1, 0, delay * .0005))
    result = oracle(words.copy(), slots, delay)
    expected.extend(result)
    for mutant in ("wrap", "one"):
        wrong[mutant] += result != oracle(words.copy(), slots, delay, mutant)
observed = subprocess.check_output([sys.argv[1]], input=data)
assert observed == expected
assert all(wrong.values())
print("matches", len(expected)//145, "corruption differences", dict(wrong))
