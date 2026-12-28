"""RE-012 #3911. Static ELF checks and two builds of the independent Rust."""
import hashlib
import platform
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run Python without -O")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SRC = Path("src/node115-lz4-literal-encoder")
TAIL, APPEND = 0x477f750, 0x477e5c0
FDE = {APPEND: (0xf00bc0, 276), 0x477e950: (0xf00c94, 1766),
       0x477f040: (0xf00ce4, 1798), TAIL: (0xf00d34, 362)}
decode = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decode.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_group(data):
    ins = {i.address: i for i in decode.disasm(data, TAIL)}
    for addr, op in {
        0x477f7b1: "lea rax, [r8 - 0x10e]",
        0x477f7b8: "movabs rdx, 0x8080808080808081",
        0x477f7c5: "shr rdx, 7", 0x477f7d2: "cmovb r11, rdx",
        0x477f7da: "jb 0x477f830", 0x477f7e2: "and eax, 3",
        0x477f7ea: "cmovne rdx, rax", 0x477f818: "add r10, 4",
        0x477f820: "jne 0x477f810", 0x477f822: "mov qword ptr [rdi + 0x10], r10",
        0x477f833: "je 0x477f874", 0x477f84f: "ja 0x477f830",
        0x477f854: "jae 0x477f8a7",
    }.items():
        i = ins[addr]
        if i.mnemonic + " " + i.op_str != op:
            raise ValueError(hex(addr))


def inspect(f):
    assert hashlib.file_digest(f, "sha256").hexdigest() == TARGET
    print("RE-012 #115", TARGET, platform.python_version(), cs.__version__)
    elf = ELFFile(f)
    text = elf.get_section_by_name(".text")
    eh = elf.get_section_by_name(".eh_frame")
    assert elf["e_machine"] == "EM_X86_64" and elf.elfclass == 64
    f.seek(eh["sh_offset"])
    assert f.read(17).hex() == "1400000000000000017a5200017810011b"
    edges = {}
    for start, (va, size) in FDE.items():
        # zR CIE above specifies signed pcrel 4-byte FDE locations.
        f.seek(eh["sh_offset"] + va - eh["sh_addr"])
        length, back, delta, span = struct.unpack("<IIiI", f.read(16))
        assert va + 4 - back == eh["sh_addr"] and length >= 12
        assert (va + 8 + delta, span) == (start, size)
        off = start - text["sh_addr"]
        assert 0 <= off <= text["sh_size"] - size
        f.seek(text["sh_offset"] + off)
        data = f.read(size)
        ins = {i.address: i for i in decode.disasm(data, start)}
        assert sum(i.size for i in ins.values()) == size
        print("FDE", hex(va), hex(start), size, len(ins), digest(data))
        if start == TAIL:
            check_group(data)
            bad = bytearray(data)
            bad[0x477f7e4 - start] ^= 1
            try:
                check_group(bytes(bad))
            except ValueError as err:
                assert str(err) == "0x477f7e2"
                print("mask 03 -> 02 rejected at", err)
            else:
                raise AssertionError("corrupt rounding accepted")
        for pc, i in ins.items():
            direct = (i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL))
            if direct and i.operands[0].type == cs.CS_OP_IMM:
                dst = i.operands[0].imm
                if start <= dst < start + size:
                    assert dst in ins
                if dst in (TAIL, APPEND):
                    edges[pc] = dst
                elif i.group(cs.CS_GRP_JUMP):
                    assert dst in ins
            if (pc in edges or 0x477f78a <= pc <= 0x477f867
                    or 0x477e5c5 <= pc <= 0x477e5ee or pc == 0x477e681):
                print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
    assert edges == {0x477ed41: APPEND, 0x477f451: APPEND, 0x477f86f: APPEND,
                     0x477ee72: TAIL, 0x477ef5c: TAIL, 0x477f582: TAIL, 0x477f66c: TAIL}


def rust(tmp):
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    test = SRC / "tests/grouped.rs"
    for path in [SRC / "src/lib.rs", test]:
        print(path, digest(path.read_bytes()))
    for mode in [[], ["--release"]]:
        cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
               "--manifest-path", str(SRC / "Cargo.toml"), "--target-dir", str(tmp)]
        result = subprocess.run(cmd + mode, capture_output=True, text=True)
        assert result.returncode == 0, result.stderr + result.stdout
        print("release" if mode else "debug")
        for line in sorted(result.stdout.splitlines()):
            if line.startswith("test ") and " ... " in line:
                print(line)
    # Under-group by one available slot. Public results should still agree.
    source = test.read_text(encoding="utf-8")
    assert source.count("eligible.min(spare)") == 1
    mutant = tmp / "mutant.rs"
    mutant.write_text(source.replace("eligible.min(spare)", "eligible.min(spare.saturating_sub(1))"), encoding="utf-8")
    lib, = (tmp / "release/deps").glob("libnode115_lz4_literal_encoder-*.rlib")
    exe = tmp / "mutant"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-O", "--test", str(mutant),
                    "--extern", f"node115_lz4_literal_encoder={lib}", "-o", str(exe)], check=True)
    r = subprocess.run([exe], capture_output=True, text=True)
    assert r.returncode == 101 and "compare_grouped_stops ... ok" in r.stdout
    assert "reciprocal_and_rounding ... FAILED" in r.stdout
    assert "count=1290 spare=4" in r.stdout
    print("spare-1 mutant survived final states, rejected at count=1290 spare=4")
    print("stops 6240 full / 195 remainder / 585 append / 390 success; batch rows 17466")


with open("artifacts/node/115/hl-node", "rb") as binary:
    inspect(binary)
with tempfile.TemporaryDirectory(dir="work") as scratch:
    rust(Path(scratch))
