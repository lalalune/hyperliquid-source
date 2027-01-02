"""Run from repository root. Only the independently compiled probe executes."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")
packet = Path(__file__).resolve().parent
binary = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(binary.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
stream = binary.open("rb")
elf = ELFFile(stream)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(section, va, size):
    sec = elf.get_section_by_name(section)
    offset = va - sec["sh_addr"]
    assert 0 <= offset <= sec["sh_size"] - size
    stream.seek(sec["sh_offset"] + offset)
    return stream.read(size)


def body(fde, start, end):
    # PC-relative sdata4 initial_location and four-byte range.
    delta, size = struct.unpack("<iI", read(".eh_frame", fde + 8, 8))
    assert (fde + 8 + delta, size) == (start, end - start)
    code = read(".text", start, size)
    ins = list(md.disasm(code, start))
    assert sum(i.size for i in ins) == size
    print(f"FDE {fde:x} {start:x}..{end:x} {size}B {len(ins)} insns")
    return ins


outer = body(0x137f418, 0x582b520, 0x582bce8)
triple = body(0xf257a4, 0x4e05c10, 0x4e05dd8)
record = body(0xfbbb58, 0x5968840, 0x5968980)
scalar = body(0xf9c470, 0x5821340, 0x5821425)
slow = body(0xf9c73c, 0x5822710, 0x582284c)
blob = body(0xf9c4b8, 0x58214b0, 0x582153d)
index = {i.address: i for seq in (outer, triple, record, scalar, slow, blob) for i in seq}


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def check(va, expected):
    i = index[va]
    show(i)
    assert i.mnemonic + " " + i.op_str == expected


def direct(seq):
    for i in seq:
        if i.mnemonic == "call" and not i.operands:
            raise ValueError("call without operands")
    calls = [i for i in seq if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM]
    for i in calls:
        show(i)
    return [i.operands[0].imm for i in calls]


check(0x582b565, "cmp eax, 2")
check(0x582b568, "jne 0x582b664")
check(0x582b576, "call 0x4e05c10")
check(0x582b580, "cmp al, 0x12")
rows = direct(triple)
assert rows == [0x5968840] * 3
fields = direct(record)
assert fields == [0x5821340, 0x5821340, 0x58214b0]
# Walk each tag outcome through the caller. Treat calls as returning, and
# select non-null allocation. Each error must bypass all later decode calls.
cfg = {i.address: i for i in triple}
for fail in (1, 2, 3, None):
    pc = triple[0].address
    seen = []
    while True:
        i = cfg[pc]
        assert pc not in seen
        seen.append(pc)
        if i.mnemonic == "ret":
            break
        take = i.mnemonic == "jmp"
        if i.group(cs.CS_GRP_JUMP) and not take:
            if i.mnemonic == "jne":
                assert cfg[seen[-2]].op_str == "dword ptr [rsp + 8], 1"
                take = fail != sum(a in seen for a in (0x4e05c56, 0x4e05ca0, 0x4e05ce5))
            else:
                assert pc == 0x4e05da1 and i.mnemonic == "je"
        pc = i.operands[0].imm if take else pc + i.size
    calls = [hex(a) for a in seen if cfg[a].mnemonic == "call"]
    print("failure", fail, "calls", *calls)
    assert len(calls) == (2 * fail - 1 if fail else 11)
    assert (0x4e05cfa in seen) == bool(fail)
    assert (0x4e05dc0 in seen) == (fail is None)

for i in triple:
    show(i)
check(0x5821354, "add rax, 8")
check(0x5821358, "mov qword ptr [rsi + 0x20], rax")
check(0x582135f, "jbe 0x5821369")
check(0x582136d, "cmp rax, 8")
check(0x5821371, "jbe 0x58213e1")
check(0x5821383, "mov r8d, 1")
check(0x5821410, "mov esi, 5")
check(0x5821415, "mov edx, 0xc")
check(0x5822729, "mov qword ptr [rsi], r9")
check(0x582272c, "mov qword ptr [rsi + 8], r10")
check(0x5822837, "mov esi, 5")
check(0x582283c, "mov edx, 0xc")
for i in blob:
    show(i)
check(0x58214c9, "add rcx, 0x800")
check(0x58214d0, "mov qword ptr [rsi + 0x20], rcx")
check(0x58214d7, "jbe 0x58214e2")
check(0x58214e6, "cmp rdx, 0x7ff")
check(0x58214f4, "sub rcx, rdx")
check(0x582151b, "mov qword ptr [rsi + 0x18], rdx")

# For the probe's one-byte scalars, project the caller into nine successive
# (wire end, logical end) thresholds. No decoder implementation in the oracle.
cost = {0x5821340: index[0x5821354].operands[1].imm,
        0x58214b0: index[0x58214c9].operands[1].imm}
width = {0x5821340: index[0x5821383].operands[1].imm,
         0x58214b0: index[0x58214e6].operands[1].imm + 1}
edges = []
wire = total = 0
for field in fields * len(rows):
    edges.append((wire, wire + width[field], total, total + cost[field]))
    wire += width[field]
    total += cost[field]
print("thresholds", edges)
maximum = 2**64 - 1


def expected():
    for cut in range(wire):
        start, end, _, charge = next(e for e in edges if e[1] > cut)
        yield f"{start} {charge} short {end - cut}"
    yield f"{wire} {total} ok"
    for limit in range(total):
        start, _, previous, charge = next(e for e in edges if e[3] > limit)
        yield f"{start} {charge} limit"
        yield f"{start} {maximum - limit + previous} limit"
    yield f"{wire} {total} ok"
    yield f"{wire} {maximum} ok"
    yield f"{wire} {maximum} ok"
    for start, end, _, charge in edges:
        if end - start == 1:
            yield f"{end} {charge} bad 5 12"
            yield f"{start} {charge} bad 5 12"


def run(*cmd):
    return subprocess.check_output(cmd, text=True)


print(run("readelf", "--version").splitlines()[0])
relocs = run("readelf", "-Wr", binary).splitlines()
for slot, target in (("64e7f80", "5822710"), ("64df508", "memcpy@GLIBC_2.14"),
                     ("64df480", "6355830"), ("64df490", "141e251")):
    row, = [line for line in relocs if line.startswith(slot.zfill(16) + " ")]
    assert target in row.split()
    print(row.rstrip())

print(run("rustc", "+1.95.0", "-V").strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    build = run("cargo", "+1.95.0", "build", "--release", "--lib", "--offline",
                "--locked", "-j2", "--manifest-path", "src/node115-bulk-record-decoder/Cargo.toml",
                "--target-dir", tmp, "--message-format=json")
    libs = [Path(f) for line in build.splitlines() for f in json.loads(line).get("filenames", [])
            if f.endswith(".rlib") and "bulk_record_decoder" in f]
    lib, = libs
    exe = Path(tmp) / "probe"
    run("rustc", "+1.95.0", "--edition=2024", "-O", packet / "probe.rs",
        "-L", "dependency=" + str(Path(tmp) / "release/deps"),
        "--extern", f"node115_bulk_record_decoder={lib}", "-o", exe)
    output = run(exe)
for n, (actual, want) in enumerate(zip(output.splitlines(), expected(), strict=True), 1):
    assert actual == want, (n, actual, want)
    if n in (1, 2051, 4101, 6150, 6151, 6152, 18534) or n >= 18538:
        print(n, actual)
print(n, "equal rows; probe stdout SHA256", hashlib.sha256(output.encode()).hexdigest())
