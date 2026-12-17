"""RE-012 #3927. Static ELF VAs, GNU objdump Intel syntax, repo root."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

if not __debug__:
    sys.exit("Run without Python -O or -OO")
sys.path.insert(0, "tools")
from foundation_lsda_call_site import decode_lsda

binary = Path("artifacts/node/115/hl-node")
data = binary.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("python3 -B", sys.argv[0])
print("RE-012 #3927 Linux x86-64 #115", digest, "python", sys.version.split()[0])
print(subprocess.check_output(["objdump", "--version"], text=True).splitlines()[0])

# Linked .rela.dyn, .gcc_except_table and .rodata have VA == offset.
rel = {a: v for a, kind, v in struct.iter_unpack("<QQq", data[0x6be8:0x16a8b0]) if kind == 8}
for slot in (0x64e0928, 0x64e0968, 0x64e0970, 0x64e1208, 0x64e0950,
             0x64df480, 0x64df498, 0x64df830, 0x64df4c0, 0x64e73a0, 0x64e74d0):
    print("RELATIVE", hex(slot), hex(rel[slot]))
assert rel[0x64e0968] == 0x1501290 and rel[0x64e73a0] == 0x3c13610
for a in (0x433a07, 0x435937, 0x436987):
    print(hex(a), data[a+1:a+1+data[a]])
for a, size in ((0x46e9bd, 36), (0x92a85b, 27)):
    print(hex(a), data[a:a+size])

code = {}
raw = {}


def decode(lo, hi):
    lines = subprocess.check_output(
        ["objdump", "-d", "-Mintel", "--insn-width=16", "--start-address="+hex(lo),
         "--stop-address="+hex(hi), binary], text=True).splitlines()
    pc = lo
    for line in lines:
        if ":\t" not in line:
            continue
        addr, op, asm = line.split("\t", 2)
        assert int(addr.strip()[:-1], 16) == pc
        raw[pc] = bytes.fromhex(op)
        assert raw[pc] == data[pc-0x1000:pc-0x1000+len(raw[pc])]
        code[pc] = " ".join(asm.split(" <")[0].split())
        pc += len(raw[pc])
    assert pc == hi


scan, join = 0x25d3f20, 0x2adce40
tables = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    fields = line.split()
    start = int(fields[0], 16)
    if start in (scan, join):
        print("FDE", line)
        decode(start, int(fields[1], 16))
        tables[start] = decode_lsda(data, int(fields[6], 16), 0)["call_sites"]
decode(0x1501290, 0x150135b)
decode(0x1680cab, 0x1680cbf)
decode(0x2b41c3f, 0x2b41c84)
decode(0x2b41dd3, 0x2b41e22)
decode(0x2b421e6, 0x2b421f4)
decode(0x5644feb, 0x564503c)
decode(0x63f0a50, 0x63f0a56)
resume, = (line for line in subprocess.check_output(
    ["readelf", "-Wr", binary], text=True).splitlines() if line.startswith("00000000064ee178 "))
assert "_Unwind_Resume@" in resume
print(resume)
for lo, hi in (
    (0x15012a5, 0x15012bc), (0x1501338, 0x150135b), (0x1680cab, 0x1680cbf),
    (0x25d3f31, 0x25d3f3c), (0x25d3f95, 0x25d3ff4), (0x25d401e, 0x25d4025),
    (0x25d406a, 0x25d40b5), (0x25d40c6, 0x25d40c7), (0x25d410d, 0x25d4129),
    (0x25d41fc, 0x25d423d), (0x25d4281, 0x25d42a5), (0x25d433c, 0x25d4345), (0x25d4352, 0x25d436d),
    (0x25d43c6, 0x25d43d0), (0x25d4428, 0x25d4431), (0x25d4446, 0x25d4455),
    (0x25d4465, 0x25d4474), (0x25d44e6, 0x25d44fc), (0x25d4585, 0x25d45ad), (0x25d45fa, 0x25d4601),
    (0x25d465a, 0x25d4662), (0x25d46d7, 0x25d46e1), (0x25d47ba, 0x25d47c1),
    (0x25d4803, 0x25d480b), (0x25d4955, 0x25d49e5), (0x25d4a57, 0x25d4aaa),
    (0x25d4b76, 0x25d4b90), (0x25d4bd6, 0x25d4bfc), (0x25d4c57, 0x25d4cab),
    (0x2adce5c, 0x2adce99), (0x2adced4, 0x2adcf0c), (0x2add0e5, 0x2add17a),
    (0x2add8cc, 0x2add8f0), (0x2add92c, 0x2add968), (0x2ade89b, 0x2ade8d1),
    (0x2ade9c3, 0x2adea15), (0x2adfcfd, 0x2adfd15),
    (0x2b41c3f, 0x2b41c84), (0x2b41dd3, 0x2b41e22), (0x2b421e6, 0x2b421f4),
    (0x5644feb, 0x564503c), (0x63f0a50, 0x63f0a56),
):
    while lo < hi:
        print(f"{lo:x} {raw[lo].hex():<24} {code[lo]}")
        lo += len(raw[lo])
    assert lo == hi


def landing(base, pc):
    row, = (r for r in tables[base]
            if 0 <= pc - base - r["start_offset"] < r["byte_length"])
    pad = int(row["landing_pad"], 16)
    target = base + pad if pad else 0
    print(f"LSDA {pc:x} -> {target:x} action {row['action']}")
    return target, row["action"]


def exits(start, stops, fallthrough=()):
    """All reachable stops, treating calls as returning and visiting loops once."""
    seen, todo, found = set(), [start], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        asm = code[pc]
        if pc in stops or asm in ("ret", "ud2", "call 63f0a50"):
            found.add(pc)
            continue
        if asm.startswith("j") and pc not in fallthrough:
            todo.append(int(asm.split()[1], 16))
        if not asm.startswith("jmp "):
            todo.append(pc + len(raw[pc]))
    return found


def route(start, *via, fallthrough=()):
    path = [start, *via]
    for pc, dest in zip(path, via):
        result = exits(pc, {dest}, fallthrough)
        assert result == {dest}, (hex(pc), hex(dest), result)
    print("route", " -> ".join(f"{pc:x}" for pc in path))


def branch(op, pc, equal):
    # JE/JNE rel8 or rel32. Reject other conditions and redirected edges.
    assert (len(op), op[:-1] if len(op) == 2 else op[:-4]) in (
        (2, b"\x74"), (2, b"\x75"), (6, b"\x0f\x84"), (6, b"\x0f\x85"))
    offset = 1 if len(op) == 2 else 2
    take = equal == (op[offset-1] & 1 == 0)
    return pc + len(op) + (int.from_bytes(op[offset:], "little", signed=True) if take else 0)


for pc, equal, dest in [
    (0x15012b6, True, 0x150134b), (0x25d3fee, True, 0x25d4b81),
    (0x25d446e, True, 0x25d4bd6), (0x2adcef9, True, 0x2add0e5),
    (0x25d3f9d, True, 0x25d400e), (0x25d3fc1, True, 0x25d4072),
    (0x25d4123, True, 0x25d47a2), (0x25d458e, True, 0x25d45d0),
    (0x25d496a, True, 0x25d496c), (0x25d49d3, True, 0x25d49a0),
    (0x2add11d, True, 0x2add123), (0x2add11d, False, 0x2add8e6),
]:
    op = raw[pc]
    assert branch(op, pc, equal) == dest
    changed = bytearray(op)
    changed[0 if len(op) == 2 else 1] ^= 1
    assert branch(changed, pc, equal) != dest
    print(f"{pc:x} equal={equal} -> {dest:x}, reversed condition rejected")

# R12 is H on the rejected-vector path. The comparison at 495f forces
# fallthrough at 496a. Neither other error path visits this comparison.
assert code[0x25d46d7] == "movabs r12,0x8000000000000000"
assert code[0x25d495f] == "cmp r12,rax"
route(0x150134b, 0x1501354, 0x150133f, 0x150134a)
route(0x25d44be, 0x25d44eb, 0x25d4230)
route(0x25d400e, 0x25d406a, 0x25d4072, 0x25d408f)
route(0x25d4072, 0x25d408f)
route(0x25d47a2, 0x25d4803, 0x25d4a57, 0x25d408f)
route(0x25d45d0, 0x25d465a, 0x25d46d7, 0x25d495f, 0x25d496c, 0x25d408f,
      fallthrough={0x25d496a})
route(0x25d408f, 0x25d409d, 0x25d40a7, 0x25d40b0, 0x25d40c6)
for start in (0x25d4a72, 0x25d4a7e, 0x25d4a8d):
    route(start, 0x25d4aa7, 0x25d40c6)
route(0x25d4b81, 0x25d4b88, 0x25d4be4)
route(0x25d4bd6, 0x25d4bde, 0x25d4be4)
route(0x2add0e5, 0x2add106, 0x2add11d)
route(0x2add123, 0x2add143, 0x2add148, 0x2add160, 0x2add16a, 0x2add8cc, 0x2adfd14)
route(0x2add8e6, 0x2add95b)
route(0x2adceff, 0x2adcf05, 0x2add148)
for call in (0x25d3fb1, 0x25d406a, 0x25d410d, 0x25d43c6, 0x25d4428, 0x25d465a,
             0x25d4803, 0x25d4b76, 0x25d4b88, 0x25d4bde):
    pad, action = landing(scan, call)
    assert pad and action == 0
    route(pad, 0x25d4ca0)
assert landing(scan, 0x25d40b0) == (0, 0)
assert landing(scan, 0x25d4bef) == (0x25d4bf6, 1)
assert landing(scan, 0x25d4c7b) == (0x25d4ca5, 1)
for call in (0x2add106, 0x2add95b):
    pad, action = landing(join, call)
    assert not action and exits(pad, set()) == {0x2ade9f3, 0x2adea10}
    print("cleanup exits 2ade9f3 2adea10")
for table, index, expected in ((0x603fc4, 0, 0x2adce92), (0x604a1c, raw[0x2add16a][-1], 0x2b421e6)):
    offset, = struct.unpack_from("<i", data, table + 4*index)
    assert table + offset == expected
    print(f"{table:x}[{index}] {offset:+d} -> {expected:x}")
