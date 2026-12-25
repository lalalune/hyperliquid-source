"""RE-009 #3923. Re-read the selected #115 batch instructions and predicate tables."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "RE-009-node115-abci-checkpoint-execution"))
from verify import SHA, Target, require, sha

node = Target()
require(sha(node.data) == SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        "wrong node")
print("Linux x86-64 node #115", SHA)


def show(start, *addresses):
    body = node.body(start)
    print(f"FDE {start:x}..{start+len(body):x} sha256 {sha(body)}")
    decoded = {i.address: i for i in node.disassemble(start, body)}
    for va in addresses:
        i = decoded[va]
        suffix = ""
        if "[rip " in i.op_str:
            slot = i.address + i.size + i.disp
            suffix = f" -> {slot:x}"
            if slot in node.relative:
                suffix += f" -> {node.relative[slot]:x}"
        print(f" {va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}{suffix}".rstrip())


# Both folds and their map adapters. These are instruction starts.
for fold, collector in ((0x58679a0, 0x5b31fc0), (0x5868030, 0x5b324b0)):
    show(fold, *(fold + n for n in (0xee, 0xf4, 0xfa, 0x13e, 0x143, 0x14d,
                                    0x1b3, 0x1cf, 0x202, 0x22f, 0x24b, 0x24f,
                                    0x2cb, 0x2cf, 0x2e4, 0x2fc, 0x296)))
    show(collector, collector + 0xac)

show(0x548c8e0, 0x548ca07, 0x548ca0c, 0x548ca13, 0x548ca8e, 0x548ca95, 0x548caad,
     0x548cad7, 0x548cadf, 0x548caf7, 0x548cb43, 0x548cb5b, 0x548cb63, 0x548cba8,
     0x548cc0b, 0x548cc25, 0x548cc3f, 0x548cc59, 0x548cc7a, 0x548cc9a, 0x548ccba,
     0x548ccda, 0x548cd05)
show(0x5b6ee00, 0x5b6f4d1, 0x5b6f4f2, 0x5b6f565, 0x5b6f582, 0x5b6f5f6, 0x5b6f612,
     0x5b6f67f, 0x5b6f6a2)

# Synthetic checkpoint group. Only the tags used by the test are resolved.
show(0x36c5b00, 0x36c5b03, 0x36c5b13, 0x36c5b15, 0x36c5b1c, 0x36c5b25, 0x36c5b4d)
show(0x36c5680, 0x36c5687, 0x36c5697, 0x36c5699, 0x36c56a0, 0x36c56a9, 0x36c56db, 0x36c56f6)
for table in (0x79b850, 0x79b400):
    for tag in (0x8b, 0x89, 0x86, 0x94, 0x8a):
        slot = table + 4 * (tag - 0x86)
        delta, = struct.unpack("<i", node.read(slot, 4))
        print(f" {table:x} tag {tag:x} slot {slot:x} -> {table+delta:x}")
show(0x38ffea0, 0x38ffeaa, 0x38ffeb3, 0x38ffec0, 0x38ffec6, 0x38ffed0, 0x38ffed3)

# Input index at +16, output index at +64, unsigned ordering and stripping.
for start in (0x5867480, 0x5865d80):
    show(start, *(start + n for n in (0xe6, 0xeb, 0xf3, 0x11a, 0x122, 0x18c, 0xba, 0xbf, 0xc7)))
show(0x53ebd70, 0x53ebdcf, 0x53ebddc, 0x53ebde0, 0x53ebde4, 0x53ebe5a, 0x53ebe5f)
show(0x5961310, 0x5961350, 0x5961355, 0x596135a, 0x596135f, 0x5961364, 0x596137b)
