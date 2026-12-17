"""RE-012 selected join edges. Read ELF bytes only, from repository root."""
import hashlib
from pathlib import Path
import struct
import subprocess

binary = Path("artifacts/node/115/hl-node")
data = binary.read_bytes()
digest = hashlib.sha256(data).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError(digest)
print("RE-012 #115", digest)
for first, last in [
    ("2adce5c", "2adce92"), ("2add160", "2add17a"),
    ("2add4ad", "2add4b3"), ("2add4c7", "2add4cd"), ("2add4ef", "2add529"),
    ("2add529", "2add55c"), ("2add5d6", "2add5dd"), ("2add652", "2add69c"),
    ("2add69c", "2add6bb"), ("2add754", "2add75b"), ("2add838", "2add8e6"),
    ("2adddb8", "2adddf7"), ("2adde6b", "2adde72"), ("2addf48", "2addf90"),
    ("2ade17e", "2ade186"), ("2ade200", "2ade207"), ("2ade27c", "2ade2c6"),
    ("2ade2d5", "2ade2f1"), ("2ade34e", "2ade353"),
    ("2b41c63", "2b41c84"), ("2b41dd3", "2b41e60"),
    ("2b421e6", "2b42208"), ("2b42262", "2b422a8"), ("2b423ed", "2b4242e"),
    ("2af4604", "2af4637"), ("2af467a", "2af46ba"), ("5644feb", "5645002"),
    ("3d6dff6", "3d6e012"),
]:
    raw = subprocess.check_output(["objdump", "-d", "-Mintel", "--insn-width=12",
                                   "--start-address=0x"+first, "--stop-address=0x"+last,
                                   binary], text=True)
    for line in raw.splitlines():
        if line.startswith(" ") and ":" in line:
            print(line.split(" <")[0].rstrip())

base = 0x604a1c
table = data[base:base+16]  # .rodata file offset equals VA
print(hex(base), table.hex())


def landing(word, entries):
    index = word ^ (1 << 63) if word >> 63 else 2
    return base + struct.unpack_from("<i", entries, index * 4)[0]


cases = [(1 << 63, 0x2b41e22), ((1 << 63)+1, 0x2b421f4),
         (0, 0x2b421eb), (4, 0x2b421eb), ((1 << 63)+3, 0x2b421e6)]
for word, expected in cases:
    actual = landing(word, table)
    print(hex(word), "->", hex(actual))
    if actual != expected:
        raise ValueError("unexpected dispatch")
for bit in range(128):
    damaged = bytearray(table)
    damaged[bit // 8] ^= 1 << (bit % 8)
    if all(landing(w, damaged) == dst for w, dst in cases):
        raise ValueError(bit)
print("128/128 single-bit dispatch changes rejected")

# Follow both successors of cleanup conditions. Calls are taken as returning.
raw = subprocess.check_output([
    "objdump", "-d", "-Mintel", "--no-show-raw-insn",
    "--start-address=0x2adce40", "--stop-address=0x2ae00f8", binary,
], text=True)
ops = {}
for line in raw.splitlines():
    if line.startswith(" ") and ":\t" in line:
        va, op = line.split(":\t", 1)
        ops[int(va, 16)] = " ".join(op.split(" <")[0].split())
following = dict(zip(ops, list(ops)[1:]))
slot = "QWORD PTR [rsp+0x1f0]"
print("direct slot references", [hex(pc) for pc, op in ops.items() if slot in op])
if ops[0x2adce88] != "mov " + slot + ",rbp":
    raise ValueError("missing initial store")
initial = int(ops[0x2adce64].split("rbp,")[1], 16)


def outputs(pc, stack=initial, reg=None):
    if pc == 0x2add8d4:
        return [reg]
    op = ops[pc]
    if op == "inc " + slot:
        stack += 1
    elif op == "mov r14," + slot:
        reg = stack
    elif op.startswith("movabs r14,"):
        reg = int(op.split(",")[1], 16)
    elif op == "inc r14":
        reg += 1
    elif slot in op or op.split()[-1].split(",")[0].startswith("r14"):
        raise ValueError(op)
    if op.startswith("j"):
        taken = outputs(int(op.split()[1], 16), stack, reg)
        if op.startswith("jmp"):
            return taken
        return taken + outputs(following[pc], stack, reg)
    return outputs(following[pc], stack, reg)


for name, start, dst in [
    ("upgrade", 0x2add554, 0x2b41e22),
    ("local queried", 0x2ade17e, 0x2b421f4),
    ("local no query", 0x2addddd, 0x2b421f4),
]:
    words = outputs(start)
    if any(landing(word, table) != dst for word in words):
        raise ValueError((name, words))
    print(name, len(words), "cleanup paths", hex(words[0]), "->", hex(dst))
    if any(landing(word ^ 1, table) == dst for word in words):
        raise ValueError("reversed decision survived")
    print(name, "reversed low bit rejected")
