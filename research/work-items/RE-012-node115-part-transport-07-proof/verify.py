"""Offline RE-012 #3911. Run from repository root with Python 3."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SRC = Path("src/node115-lz4-match-sequence")
CASES = Path("research/work-items/RE-012-lz4-match-sequence-115/cases.tsv")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def read(elf, va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    data = elf.stream.read(size)
    assert len(data) == size
    return data


def body(elf, record, start, end):
    length, back, delta, size = struct.unpack("<IIiI", read(elf, record, 16))
    cie = record + 4 - back
    assert cie == 0xca6ed8 and length == 76
    # zR, pcrel signed four-byte initial location
    assert read(elf, cie + 8, 9) == bytes.fromhex("017a5200017810011b")
    assert record + 8 + delta == start and size == end - start
    raw = read(elf, start, size)
    ins = {i.address: i for i in MD.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == size
    print(f"FDE {record:#x} [{start:#x},{end:#x}) {len(ins)} instructions")
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def check(ins, start, scalar, final, loop, literal, verbose=True):
    # Require the full ordered non-padding path, including all outgoing
    # branches before the scalar loop and the only grouped length store.
    common = "cmp rsi, 0xff|jb %s|" % hex(final)
    mul = "movabs rdx, 0x8080808080808081|mul rdx|shr rdx, 7|"
    if literal:
        path = ("lea rsi, [r11 - 0xf]|" + common + "lea rax, [r11 - 0x10e]|" + mul +
                "not r13|add r13, r8|cmp rdx, r13|cmovb r13, rdx|cmp r13, 4|"
                f"jb {scalar:#x}|inc r13|mov eax, r13d|and eax, 3|mov edx, 4|"
                "cmove rax, rdx|sub r13, rax|lea rax, [rdi + r13]|mov rdx, r13|"
                "shl rdx, 8|mov r8, r13|sub r8, rdx|add rsi, r8|"
                "mov dword ptr [rcx + rdi], 0xffffffff|add rdi, 4|add r13, -4|"
                f"jne {loop:#x}|mov qword ptr [r10 + 0x10], rdi|mov rdi, rax|"
                "mov r8, qword ptr [rsp + 0x18]")
        cursor = "rdi"
    else:
        path = ("lea rsi, [rax - 0xf]|" + common + "add rax, -0x10e|" + mul +
                "mov rax, r8|sub rax, rdi|add rax, -2|cmp rdx, rax|cmovb rax, rdx|"
                f"cmp rax, 4|jb {scalar:#x}|mov r9, r8|inc rax|mov edx, eax|"
                "and edx, 3|mov edi, 4|cmove rdx, rdi|sub rax, rdx|"
                "lea rdx, [rax + r13]|mov rdi, rax|shl rdi, 8|mov r8, rax|"
                "sub r8, rdi|add rsi, r8|mov dword ptr [rcx + r13], 0xffffffff|"
                f"add r13, 4|add rax, -4|jne {loop:#x}|"
                "mov qword ptr [r11 + 0x10], r13|mov r13, rdx|mov r8, r9")
        cursor = "r13"
    seq = [i for a, i in ins.items() if start <= a < scalar and "nop" not in i.mnemonic]
    actual = [i.mnemonic + " " + i.op_str for i in seq]
    assert actual == path.split("|"), "group path mismatch"
    assert ins[loop].op_str.startswith("dword ptr")
    assert ins[scalar].op_str == "r8, " + cursor and ins[scalar].mnemonic == "cmp"
    assert ins[final].op_str == cursor + ", r8" and ins[final].mnemonic == "cmp"
    if verbose:
        for i in seq:
            if i.address in (start, loop) or i.mnemonic.startswith("j") or i.op_str.startswith("qword ptr"):
                show(i)


def static():
    with open("artifacts/node/115/hl-node", "rb") as f:
        assert hashlib.sha256(f.read()).hexdigest() == SHA
        print("RE-012-node115-part-transport-07-proof #115", SHA)
        print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
        elf = ELFFile(f)
        small = body(elf, 0xf00c94, 0x477e950, 0x477f036)
        large = body(elf, 0xf00ce4, 0x477f040, 0x477f746)
        for ins, call in [(small, 0x477ed41), (large, 0x477f451)]:
            assert (ins[call].mnemonic, ins[call].op_str) == ("call", "0x477e5c0")
            show(ins[call])
        args = (0x477ec65, 0x477ecf0, 0x477ed14, 0x477ecd0, True)
        check(small, *args)
        check(small, 0x477ed8c, 0x477ee20, 0x477ee45, 0x477ee00, False)
        check(large, 0x477f373, 0x477f400, 0x477f424, 0x477f3e0, True)
        check(large, 0x477f49c, 0x477f530, 0x477f555, 0x477f510, False)
        a = 0x477ec9b
        bad = bytearray(small[a].bytes)
        assert bad[-1] == 4
        bad[-1] = 5
        changed = next(MD.disasm(bytes(bad), a))
        try:
            check({**small, a: changed}, *args, verbose=False)
        except AssertionError as err:
            assert str(err) == "group path mismatch"
            print("rejected corrupted threshold")
            show(changed)
        else:
            raise AssertionError("accepted corrupt comparison")


def rust(tmp):
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    data = CASES.read_bytes()
    assert hashlib.sha256(data).hexdigest() == "2204ec4f23de5cfdd4017f729996069e45cb5feafa289d8855c69681efddc9fc"
    inputs, expected = zip(*(row.rsplit(b"\t", 1) for row in data.splitlines()))
    cargo = ["cargo", "+1.95.0", "test", "--locked", "--offline", "-j2",
             "--manifest-path", SRC / "Cargo.toml", "--target-dir", tmp]
    for profile in ("debug", "release"):
        log = subprocess.check_output(cargo + ([] if profile == "debug" else ["--release"]) + ["--", "--test-threads=1"], text=True)
        print(profile, *[line for line in log.splitlines() if line.startswith("test ") and " ... " in line], sep="\n")
        out = subprocess.check_output([tmp / profile / "match-sequence-probe"],
                                      input=b"\n".join(inputs) + b"\n")
        assert out == b"\n".join(expected) + b"\n"
        print(len(inputs), "full sink/status/used matches", hashlib.sha256(out).hexdigest())
    source = (SRC / "tests/grouped.rs").read_text()
    mutant = tmp / "mutant.rs"
    mutant.write_text(source[source.index("// Both"):source.index("#[test]\nfn compare_both")].replace("(remaining / 255).saturating_sub(1)", "remaining / 255"))
    exe = tmp / "mutant"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--test", mutant, "-o", exe], check=True)
    fail = subprocess.run([exe], capture_output=True, text=True)
    assert fail.returncode == 101 and "excess=1020 free=4" in fail.stdout
    print("rejected Rust mutant grouping all FF bytes at excess=1020 free=4")


if __name__ == "__main__":
    static()
    with tempfile.TemporaryDirectory(dir="work") as d:
        rust(Path(d))
