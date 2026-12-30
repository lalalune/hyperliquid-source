"""Static #115 argument-cache output and allocation edges. Run from repo root."""
from pathlib import Path
import hashlib
import subprocess

binary = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(binary.read_bytes()).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError(digest)
print("RE-009 #3923 Linux x86-64 #115", digest)
print("python3", Path(__file__).resolve().relative_to(Path.cwd()))


def run(*args):
    return subprocess.check_output(args, text=True)


slots = {
    0x64ec5d0: 0x5c78370, 0x64ec698: 0x64fffb8, 0x64ec6a0: 0x5c9ad9a,
    0x64e02e8: 0x5c9b050,
    0x64f01c0: 0x1568de0, 0x63fe270: 0x155fd80, 0x64e0b20: 0x1560a40,
    0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df498: 0x141e264,
    0x64df6b0: 0x141e280, 0x64df490: 0x141e251, 0x64df6a8: 0x5c827a0,
    0x64ec700: 0x5c9af00, 0x64df508: "memcpy@GLIBC_2.14",
}
found = {}
for row in run("readelf", "-rW", binary).splitlines():
    fields = row.split()
    if not fields or len(fields[0]) != 16 or not fields[0].startswith("0000"):
        continue
    slot = int(fields[0], 16)
    if slot in slots:
        print(row)
        if fields[2] == "R_X86_64_RELATIVE":
            found[slot] = int(fields[3], 16)
        elif fields[2] == "R_X86_64_GLOB_DAT":
            found[slot] = fields[4]
if slots != found:
    raise ValueError(found)

# Decode from FDE starts, retain only the relevant instructions.
ranges = {
    0x5c9af00: [], 0x5c78370: [], 0x5c81140: [],
    0x4d98c40: [(0x4d98ee8, 0x4d98eef)],
    0x38c56f0: [(0x38c644d, 0x38c6454)],
    0x1568de0: [(0x1568df1, 0x1568df6), (0x15695b1, 0x1569646),
                (0x156967e, 0x1569688), (0x15696ba, 0x15696bc)],
    0x6355830: [(0x6355830, 0x6355857), (0x63558c0, 0x63558c5)],
    0x635de30: [(0x635de30, 0x635de51)],
    0x155fd80: [(0x155fd85, 0x155fdba)],
    0x1560a40: [(0x1560a40, 0x1560a59), (0x1560a9c, 0x1560aab)],
    0x141e264: [], 0x141e251: [], 0x5c827a0: [],
}
ins = {}
for row in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
    start, end = (int(x, 16) for x in row.split()[:2])
    if start not in ranges:
        continue
    print("FDE", row)
    for line in run("objdump", "-dw", "-Mintel", f"--start-address={start}",
                    f"--stop-address={end}", binary).splitlines():
        if line.count("\t") < 2:
            continue
        addr, raw, asm = line.split("\t", 2)
        va = int(addr.strip(" :"), 16)
        if not ranges[start] or any(a <= va < b for a, b in ranges[start]):
            ins[va] = " ".join(asm.split(" <")[0].split())
            print(hex(va), raw.strip(), ins[va])


def check(rows):
    for addr, expected in {
        0x5c9af14: "# 64ec5d0", 0x5c78374: "call 5c81140",
        0x5c81140: "# 64ec698", 0x5c8114d: "jne 5c81156",
        0x5c8114f: "# 64ec6a0", 0x5c81164: "call rcx", 0x5c81166: "# 64e02e8",
        0x15695dd: "mov rdi,rbx", 0x15695f8: "mov rdx,rbx",
        0x6355848: "lea rax,[rdi+0x7]", 0x6355853: "shr rax,0x3",
        0x4d98ee8: "# 64f01c0", 0x38c644d: "# 64f01c0",
        0x15695bb: "call 150caf0", 0x15695c3: "test rdx,rdx",
        0x15695c6: "jns 15695d8", 0x15695cd: "# 64df498",
        0x15695d8: "je 1569603", 0x1569603: "mov r14d,0x1",
        0x15695e0: "# 64df480", 0x6355834: "cmp rdi,0x1000",
        0x635583b: "ja 63558c0", 0x15695e9: "je 156967e",
        0x156967e: "mov edi,0x1", 0x1569683: "jmp 15695ca",
        0x15695fb: "# 64df508", 0x1569601: "jmp 1569609",
        0x156960e: "mov QWORD PTR [rax],rbx",
        0x1569611: "mov QWORD PTR [rax+0x8],r14",
        0x1569615: "mov QWORD PTR [rax+0x10],rbx",
        0x1569620: "je 156962f", 0x1569629: "# 64df4a0",
        0x155fda9: "mov QWORD PTR [rbx+0x10],rax",
        0x155fdb2: "movups XMMWORD PTR [rbx],xmm0",
        0x1560a4a: "# 64f01c8", 0x1560a51: "# 64f01d0",
        0x1560a9c: "# 64f01c8", 0x1560aa3: "# 64f01d0",
        0x141e26b: "jne 141e273", 0x141e26d: "# 64df6b0",
        0x141e273: "# 64df490", 0x141e25e: "# 64df6a8", 0x5c827ad: "# 64ec700",
    }.items():
        if not rows[addr].endswith(expected):
            raise ValueError(hex(addr), rows[addr])


check(ins)
print("PASS output edges")
for addr, replacement in [(0x1569603, "mov r14d,0x0"), (0x635583b, "jae 63558c0"),
                          (0x15695fb, "# 64df4a0"), (0x155fda9, "mov QWORD PTR [rbx+0x8],rax")]:
    try:
        check(ins | {addr: replacement})
    except ValueError:
        print("REJECT", hex(addr), replacement)
    else:
        raise ValueError("accepted corrupted instruction")

# Evaluate the checked unsigned comparison and index, without running the ELF.
limit = int(ins[0x6355834].split(",")[1], 16)
for length, expected_index in [(1, 1), (8, 1), (9, 2), (4095, 512),
                               (4096, 512), (4097, None)]:
    index = None if length > limit else (length + 7) >> 3
    if index != expected_index:
        raise ValueError(length, index)
    print("PASS size", length, "index" if index else "jump", index or "0x63558c0")
