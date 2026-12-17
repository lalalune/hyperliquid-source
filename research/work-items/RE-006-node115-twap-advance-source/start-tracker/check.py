"""Normal start path. Replay the two full insertion comparisons first."""
from pathlib import Path
import runpy
import subprocess

base_dir = Path(__file__).resolve().parents[2]
edges = base_dir / "RE-006-node115-twap-finish-source/order-insert/edges.py"
c = runpy.run_path(str(edges))
print(subprocess.check_output(["rustc", "-Vv"], text=True))
md = c["md"]


def check(base, raw, lookup, resolve, insert, verbose=False):
    rows = {i.address-base: i for i in md.disasm(raw, base)}
    assert sum(i.size for i in rows.values()) == len(raw)
    expected = {
        0x11: "mov r14, rdi", 0x14: "lea r12, [rsi + 0x58]",
        0x27: "mov rbx, qword ptr [rsi + 0x38]",
        0x2f: "lea r13, [rsi + 0x4c]",
        0x104: "movups xmm0, xmmword ptr [rsi]",
        0x107: "movups xmm1, xmmword ptr [rsi + 0x10]",
        0x10b: "movaps xmmword ptr [rsp + 0x20], xmm0",
        0x110: "movaps xmmword ptr [rsp + 0x30], xmm1",
        0x123: "mov rax, qword ptr [r13]",
        0x127: "mov qword ptr [rsp + 0x68], rax",
        0x130: "mov dword ptr [rsp + 0x70], eax",
        0x134: "xorps xmm0, xmm0",
        0x137: "movaps xmmword ptr [rsp + 0x50], xmm0",
        0x13c: "mov qword ptr [rsp + 0x60], 1",
        0x1e3: "mov eax, dword ptr [r13 + 8]",
        0x1e7: "mov dword ptr [rsp + 0xa0], eax",
        0x1ee: "mov rax, qword ptr [r13]",
        0x1f2: "mov qword ptr [rsp + 0x98], rax",
        0x1fa: "movups xmm0, xmmword ptr [r12]",
        0x1ff: "movups xmmword ptr [rsp + 0xa4], xmm0",
        0x207: "mov eax, dword ptr [r12 + 0x10]",
        0x20c: "mov dword ptr [rsp + 0xb4], eax",
        0x213: "mov qword ptr [rsp + 0x90], rbx",
        0x21b: "lea rsi, [rsp + 0x90]", 0x223: "mov rdi, r14",
        0x226: "call 0x4ecb990", 0x22b: "add r14, 0x18",
        0x237: "mov rdx, rsp", 0x240: f"call {lookup:#x}",
        0x248: f"call {resolve:#x}", 0x255: "lea rcx, [rsp + 0x20]",
        0x25a: "mov rsi, rax", 0x25d: "mov rdx, rbx",
        0x260: f"call {insert:#x}",
    }
    for off, want in expected.items():
        i = rows[off]
        assert i.mnemonic + " " + i.op_str == want, (hex(off), i.op_str, want)
    assert [off for off, i in rows.items() if 0x1e3 <= off <= 0x260
            and (i.mnemonic.startswith("j") or i.mnemonic == "call")] == [
                0x226, 0x240, 0x248, 0x260]
    if verbose:
        for i in rows.values():
            print(hex(i.address), i.bytes.hex(), i.mnemonic + (" " + i.op_str if i.op_str else ""))


for (start, insert, *_), lookup, resolve in zip(
    c["pairs"], [0x4dc5ad0, 0x4dc2040], [0x4da6d70, 0x4da7360], strict=True
):
    raw = c["get"](start, 0x295)
    check(start, raw, lookup, resolve, insert, True)
    for off in (0x32, 0x144, 0x1e7+6, 0x227, 0x241, 0x249, 0x261):
        bad = bytearray(raw)
        bad[off] ^= 1
        try:
            check(start, bad, lookup, resolve, insert)
        except (AssertionError, KeyError):
            print("rejected", hex(start+off))
        else:
            raise AssertionError(hex(off))
