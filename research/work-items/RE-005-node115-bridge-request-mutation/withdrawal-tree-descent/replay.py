"""Static node #115 withdrawal path checks with offline Rust fixtures."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import subprocess

d = Path(__file__).resolve().parent
for path in ["src/bridge/src/state.rs", "src/bridge/tests/withdrawal_tree_lookup.rs",
             "src/bridge/Cargo.lock", "src/bridge/tests/withdrawal_selection.rs"]:
    print(hashlib.sha256(Path(path).read_bytes()).hexdigest(), path)
for tool in ["rustc", "cargo"]:
    print(subprocess.check_output([tool, "+1.95.0", "-V"], text=True).strip())
with contextlib.redirect_stdout(io.StringIO()) as previous:
    data = runpy.run_path(str(d.parent / "withdrawal-no-voter/replay.py"))
lines = previous.getvalue().splitlines()
print(*lines[:10], sep="\n")
print(*[x for x in lines if "mutations rejected" in x or "test result:" in x], sep="\n")
code, cs, image = (data[k] for k in ("code", "cs", "image"))
data["records"]("-wf", "pc=00000000035be980..00000000035bea90")
for i in cs.disasm(image[0x35bd980:0x35bda90], 0x35be980):
    code[i.address] = i
assert i.address+i.size == 0x35bea90
for start,end in [(0x35be980,0x35bea90),(0x368a051,0x368a0b8),
                  (0x3689935,0x3689a1e),(0x3689aaa,0x3689abf),(0x3689f3b,0x3689f45)]:
    while start < end:
        i = code[start]
        print(hex(start),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
        start += i.size
    assert start == end

checks = {
    0x368a077:"mov rsi, qword ptr [rsp + 0xd0]",
    0x368a082:"je 0x368a05b", 0x368a084:"mov rdx, qword ptr [rsp + 0xd8]",
    0x368a091:"call 0x35be980", 0x368a096:"cmp dword ptr [rsp + 8], 1",
    0x368a09b:"je 0x368a05b", 0x368a09d:"mov rax, qword ptr [rsp + 0x20]",
    0x368a0a2:"shl rax, 6", 0x368a0a6:"add rax, qword ptr [rsp + 0x10]",
    0x368a0ab:"mov rcx, qword ptr [rax + 0x20]", 0x368a0b2:"je 0x368a155",
    0x35be99b:"mov rbp, qword ptr [rcx]", 0x35be99e:"add r12, 8",
    0x35be9a9:"movzx r14d, word ptr [rsi + 0x42a]",
    0x35be9b6:"lea r13, [rsi + 0x2c8]", 0x35be9d0:"cmp rbp, qword ptr [r13 - 8]",
    0x35be9d4:"seta al", 0x35be9d7:"sbb al, 0", 0x35be9dc:"add r13, 0x20",
    0x35be9ed:"mov edx, 0x14", 0x35be9f8:"call r15", 0x35bea09:"je 0x35be9d0",
    0x35bea15:"je 0x35bea5a", 0x35bea41:"jb 0x35bea89",
    0x35bea48:"mov rsi, qword ptr [rsi + rbx*8 + 0x430]",
    0x35bea73:"mov qword ptr [rax + 0x18], rbx", 0x35bea89:"mov ecx, 1",
    0x3689964:"je 0x368993f", 0x368997f:"lea rsi, [rax + 0x2c0]",
    0x3689986:"movzx r12d, word ptr [rax + 0x42a]", 0x3689993:"lea r15, [rax - 0x40]",
    0x36899b9:"mov edx, 0x20", 0x36899c1:"call rbx", 0x36899d0:"add r15, 0x40",
    0x36899e0:"je 0x36899b0", 0x36899e9:"jmp 0x3689aaa",
    0x3689a01:"jb 0x3689f3b", 0x3689a11:"mov rax, qword ptr [rax + r13*8 + 0x430]",
    0x3689a19:"jmp 0x368997f", 0x3689ab9:"cmp qword ptr [r15 + 0x20], rax",
    0x3689abd:"jne 0x3689a7c", 0x3689f3e:"xor ecx, ecx",
}
for va, expected in checks.items():
    data["check"](va, expected)
for va in [0x35be9a2, 0x3689978]:
    i = code[va]
    assert va+i.size+i.disp == 0x64dfb50
print(len(checks), "additional instruction mutations rejected")
for profile in [[], ["--release"]]:
    log = subprocess.check_output(["cargo","+1.95.0","test","--locked","--offline",
        "--manifest-path","src/bridge/Cargo.toml","--test","withdrawal_tree_lookup",
        *profile,"--","--test-threads=1","--nocapture"],text=True)
    assert log.count("slot At") == 22
    for side in ("At80","AtB8"):
        for i in range(11):
            status = ("Ok([Some(1), Some(0), None, Some(0)])","Err(Nonempty)","Err(NoVoter)")[i%3]
            trace = f"slot {side} {1+256*i} {status}"
            assert log.count(trace) == 1
            print(profile,trace)
