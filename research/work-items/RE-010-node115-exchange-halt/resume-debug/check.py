"""Offline RE-010 resume error comparison. Run with resume-debug-A or resume-debug-B."""
import re
import sys
import struct
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"resume-tracking"))
from replay import body, compare, data, elf, root, run, section, sha, src

assert root.name in ("resume-debug-A", "resume-debug-B")
deps = root/"target/release/deps"
deps.mkdir(parents=True, exist_ok=True)
flags = "rustc +1.95.0 --edition=2021 -O".split()
print(*flags)
for name in ("resume_error.rs", "resume_debug.rs"):
    print(name, sha((src/name).read_bytes()))
lib = root/"libresume_error.rlib"
run(*flags, "--crate-type=rlib", src/"resume_error.rs", "-o", lib)
cmd = flags + ["--extern", f"resume_error={lib}", src/"resume_debug.rs"]
obj = deps/"coll_lib-debug.o"
run(*cmd, "--crate-type=lib", "--emit=obj", "-o", obj)
run(*cmd, "--test", "-o", root/"owned")
result = run(root/"owned", "--nocapture", "--test-threads=1")
print(result.split("finished in")[0].strip())
print(run("objdump", "-dr", obj).replace(str(obj), obj.name))
shim = section("fmt..Display")
debug = section("fmt..Debug")
assert len(shim[2]) == 1 and "ResumeError" in shim[2][0][2]
assert debug[2][0][2] == ".text."+shim[0] and debug[2][2][2].endswith("fmt5write")
symbol = debug[2][1][2]
row, = [l.split() for l in run("objdump", "-t", obj).splitlines() if l.endswith(symbol)]
assert ".rodata.str1.1" in row and int(row[0], 16) == 0
run("objcopy", "-O", "binary", "-j", ".rodata.str1.1", obj, root/"template")
template = (root/"template").read_bytes()
assert template == data[0x43b857:0x43b859] == b"\xc0\x00"
print("template", template.hex())
rel = run("readelf", "-rW", elf)
for slot, target in [(0x648c610, 0x46ef6d0), (0x64df6f0, 0x1680500), (0x64e28a0, 0x46ef710)]:
    r, = re.findall(f"^{slot:016x} .*", rel, re.M)
    print(r)
    assert r.split()[2:] == ["R_X86_64_RELATIVE", f"{target:x}"]
compare(0x46ef6d0, debug, [0x46dd810, 0x43b857, 0x64df6f0])
compare(0x46dd810, shim, [0x64e28a0])
_, ins = body(0x46ef710)
lookup = {i.address:i for i in ins}


def trace(block):
    for i in block:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    return [i.mnemonic+" "+i.op_str for i in block]


assert trace(ins[:6]) == [
    "sub rsp, 0x38", "movzx eax, word ptr [rdi]", "lea rcx, [rip - 0x3f16b02]",
    "movsxd rax, dword ptr [rcx + rax*4]", "add rax, rcx", "jmp rax"]
table = ins[2].address + ins[2].size + ins[2].disp
assert table == 0x7d8c1c
for tag in (0x156, 0x178):
    slot = table + tag*4
    off = data[slot:slot+4]
    start = table + struct.unpack("<i", off)[0]
    print(hex(tag), hex(slot), off.hex(), hex(start))
    block = ins[ins.index(lookup[start]):][:7]
    lines = trace(block)
    assert lines[:3] == ["mov rdi, qword ptr [rsi]", "mov rax, qword ptr [rsi + 8]",
                         "mov rax, qword ptr [rax + 0x18]"]
    assert lines[3].startswith("lea rsi, [rip ") and lines[4].startswith("mov edx, 0x")
    assert lines[5:] == ["add rsp, 0x38", "jmp rax"]
    a = block[3].address + block[3].size + block[3].disp
    n = block[4].operands[1].imm
    msg = data[a:a+n]
    print(hex(a), n, msg.hex(), msg)
    expected, = re.findall(f"{tag:#x} ([^\n]+)", result)
    assert msg == expected.encode()
    assert data[a+1:a+n+1] != msg and msg[:-1] != expected.encode()
    assert struct.unpack("<i", off)[0]+table+1 not in lookup
    print("shifted table target, shifted literal and short length rejected")
