"""Static normal-return trace for node #115 GovVote. Run from repository root."""
import hashlib
import platform
import struct
import subprocess
from pathlib import Path

if not __debug__:
    raise RuntimeError("assertions required")

binary = Path("artifacts/node/115/hl-node")
image = binary.read_bytes()
digest = hashlib.sha256(image).hexdigest()
print("RE-005 #3912 Linux x86-64 #115", digest)
print("python3", Path(__file__).resolve().relative_to(Path.cwd()))
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError("wrong artifact")


def run(*args):
    return subprocess.check_output(args, text=True)


print(platform.system(), platform.machine(), platform.python_version())
for tool in ("objdump", "readelf"):
    print(run(tool, "--version").splitlines()[0])
for line in run("readelf", "-SW", binary).splitlines():
    if " .rodata " in line or " .text " in line:
        print(line)
for line in run("readelf", "-rW", binary).splitlines():
    if line.startswith("00000000064e0ad8 "):
        print(line)
        slot, info, kind, target = line.split()
        assert kind == "R_X86_64_RELATIVE" and int(target, 16) == 0x1536a90

bridge, wrap, recover = 0x46e5ab0, 0x442fe20, 0x1536a90
ops, following = {}, {}
for row in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines():
    if not row.startswith(("0x44f5790\t", "0x46e5ab0\t", "0x442fe20\t", "0x1536a90\t")):
        continue
    print(row)
    start, stop = row.split()[:2]
    pc = int(start, 16)
    for line in run("objdump", "-d", "-Mintel", "--insn-width=16",
                    "--start-address="+start, "--stop-address="+stop, binary).splitlines():
        if ":\t" not in line:
            continue
        addr, raw, ins = line.split("\t", 2)
        assert int(addr[:-1], 16) == pc
        ops[pc] = " ".join(ins.split(" <")[0].split())
        following[pc] = pc + len(bytes.fromhex(raw))
        if (pc in (0x44f5790, 0x44f5791, 0x44f5798) or "rbx" in ins or ops[pc].startswith(("j", "ret")) or
                0x44f5841 <= pc <= 0x44f58d3 or
                bridge <= pc <= 0x46e5b17 or 0x46e5b43 <= pc <= 0x46e5b73 or
                0x1536a9f <= pc <= 0x1536ac5 or 0x1536b31 <= pc <= 0x1536b5d or
                pc in (0x1536baa, 0x1536cc0, 0x1536f0f, 0x1536f14, 0x1536f22,
                       0x46e5c48, 0x442ff5f, 0x44300e1, 0x44300e5)):
            print(f"{pc:x} {raw.strip():32} {ops[pc]}")
        pc = following[pc]
    assert pc == int(stop, 16)


def table(base, count):
    offsets = struct.unpack_from(f"<{count}i", image, base)
    dest = [base + offset for offset in offsets]
    print(hex(base), " ".join(map(hex, dest)))
    return dest


switches = {0x1536b47: table(0x466818, 29), 0x46e5b73: table(0x7d84a4, 6)}


def returns(entry, code, delegated=()):
    """Follow both conditional edges. Track the last tag store through joins."""
    todo, seen, exits = [(entry, None)], set(), set()
    while todo:
        pc, tag = todo.pop()
        if (pc, tag) in seen:
            continue
        seen.add((pc, tag))
        ins = code[pc]
        if ins == "ret":
            exits.add((pc, tag))
            continue
        if ins == "ud2":
            continue
        if ins.startswith("mov BYTE PTR [rbx],"):
            tag = int(ins.split(",")[1], 16)
        if pc == 0x46e5b00:
            todo.extend((following[pc], t) for t in delegated)
            continue
        if ins.startswith("j"):
            targets = switches[pc] if pc in switches else [int(ins.split()[1], 16)]
            todo.extend((dest, tag) for dest in targets)
            if ins.startswith("jmp "):
                continue
        todo.append((following[pc], tag))
    return exits


def check(code):
    assert code[0x44f5853] == "call 46e5ab0"
    assert code[0x46e5acc] == "call 442fe20"
    assert code[0x46e5b00] == "call QWORD PTR [rip+0x1dfafd2] # " + slot.lstrip("0")
    assert code[0x46e5abe] == "mov r14,rsi"
    assert code[0x46e5afa] == "mov rdi,rbx"
    assert code[0x46e5afd] == "mov rsi,r14"
    assert code[0x46e5ad1] == "cmp BYTE PTR [rsp+0x60],0x1"
    assert code[0x44f5858] == "cmp BYTE PTR [rsp+0x18],0x1"
    assert code[0x44f586b] == "mov cx,0x7e"
    assert code[0x44f58cf] == "mov cx,0x1a2"
    assert code[0x46e5ad6] == "je 46e5b18"
    assert code[0x44f585d] == "jne 44f587b"
    assert returns(wrap, code) == {(0x4430113, 0), (0x4430113, 1)}
    recovered = returns(recover, code)
    assert recovered == {(0x1536f0e, 0), (0x1536f0e, 1)}
    delegated = {tag for _, tag in recovered}
    assert returns(bridge, code, delegated) == {(0x46e5b17, 0), (0x46e5b17, 1)}
    assert returns(0x46e5b18, code) == {(0x46e5b17, 1)}


check(ops)
print("PASS wrapper, recovery, bridge normal tags {0,1}, local error arm {1}")
for pc, replacement in [(0x46e5afd, "mov rsi,rbx"),
                        (0x46e5b00, "call QWORD PTR [rip+0x1dfafda] # 64e0ae0"),
                        (0x1536efc, "mov BYTE PTR [rbx],0x2"),
                        (0x46e5c51, "mov BYTE PTR [rbx],0x0"),
                        (0x44f585d, "je 44f587b")]:
    try:
        check({**ops, pc: replacement})
    except AssertionError:
        print("REJECT", hex(pc), replacement)
    else:
        raise ValueError("missed mutation")
