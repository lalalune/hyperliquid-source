"""Run from repository root. Only the newly compiled Rust is executed."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile
from elftools.elf.descriptions import describe_reloc_type

HERE = Path(__file__).resolve().parent
SRC = Path("src/node115-scale-zero-caller")
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
if not __debug__:
    raise SystemExit("checks require assertions")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def static():
    with open("artifacts/node/115/hl-node", "rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == PIN
        print("node115", PIN, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
        elf = ELFFile(f)
        sec = elf.get_section_by_name(".eh_frame")
        cfi = CallFrameInfo(io.BytesIO(sec.data()), sec.data_size, sec["sh_addr"],
                            elf.get_dwarf_info().structs, for_eh_frame=True)

        def read(va, n):
            f.seek(next(elf.address_offsets(va, n)))
            return f.read(n)

        ins = {}
        for va, end, record in [
            (0x2bb2ec0, 0x2bb339f, 0xd8354c),
            (0x3693bd0, 0x36943ef, 0xe00470),
            (0x3f10820, 0x3f1093e, 0xe72a30),
            (0x63efe40, 0x63efeb1, 0x103d450),
            (0x3be2a50, 0x3be2d77, 0xe4e798),
        ]:
            entry = cfi._parse_entry_at(record - sec["sh_addr"])
            assert (entry["initial_location"], entry["address_range"]) == (va, end-va)
            body = read(va, end-va)
            block = {i.address: i for i in MD.disasm(body, va)}
            assert sum(i.size for i in block.values()) == len(body)
            if va == 0x3693bd0:
                for i in block.values():
                    if i.group(capstone.CS_GRP_JUMP):
                        assert i.operands[0].type == capstone.CS_OP_IMM
                        assert i.operands[0].imm in block
            ins.update(block)
            print("FDE", hex(record), hex(va), hex(end), len(block), sha(body))

        def rip(at):
            i = ins[at]
            m = i.operands[-1].mem
            assert m.base == capstone.x86.X86_REG_RIP
            return i.address + i.size + m.disp

        # No intervening writes to the saved argument on either lookup path.
        assert [a for a, i in ins.items() if 0x3693bd0 <= a <= 0x3693edb
                and "[rsp + 0x10]" in i.op_str] == [0x3693be7, 0x3693edb]
        assert all(ins[a].mnemonic == "call" for a in (0x2bb3202, 0x3693e59))
        slots = {rip(0x2bb3202): 0x3693bd0, rip(0x3693e59): 0x63efe40}
        rela = elf.get_section_by_name(".rela.dyn")
        raw = rela.data()
        hits = {a: (t, v) for a, t, v in struct.iter_unpack("<QQq", raw) if a in slots}
        for a, dest in slots.items():
            assert hits[a] == (8, dest)
            print("R_X86_64_RELATIVE", hex(a), hex(dest))

        data = {a: read(rip(a), 8) for a in (
            0x3693e47, 0x63efe44, 0x63efe50, 0x3693e67, 0x3693e75,
            0x3693e83, 0x3693e97, 0x3693eb8)}
        for at, b in data.items():
            print("data", hex(at), hex(rip(at)), b.hex())
        ops = {a: i.mnemonic + " " + i.op_str for a, i in ins.items()}
        for a, i in ins.items():
            if (0x3693e59 <= a < 0x3693f2b or 0x63efe40 <= a < 0x63efeb1 or a in (
                    0x3693be1, 0x3693e07, 0x3f10828, 0x3f10832, 0x3f10836,
                    0x3f1083d, 0x3f10842, 0x3be2a70, 0x3be2c5a, 0x3be2c66,
                    0x3be2c6a, 0x3be2c76,
                    0x2bb31f2, 0x2bb3202, 0x3693be7, 0x3693dff, 0x3693e15,
                    0x3693e18, 0x3693e20, 0x3693e55,
                    0x3be2a6c, 0x3be2ae3, 0x3be2c49, 0x3be2c71, 0x3be2c7d)):
                print(f"{a:x}", i.bytes.hex(), ops[a].rstrip())
        check(ops, data)
        for label, at, value in [
            ("asset slot", 0x3693edb, "mov rsi, qword ptr [rsp + 0x20]"),
            ("quotient decrement", 0x3693f08, "dec rax"),
            ("round bias", 0x63efe50, struct.pack("<d", 0.5)),
        ]:
            try:
                if isinstance(value, bytes):
                    check(ops, {**data, at: value})
                else:
                    check({**ops, at: value}, data)
            except AssertionError as exc:
                assert exc.args == (hex(at),)
                print("rejected", label, hex(at))
            else:
                raise AssertionError(label)
        return struct.unpack("<d", data[0x3693e47])[0], struct.unpack("<d", data[0x63efe50])[0]


def check(ops, data):
    for a, value in zip(data, [0.98, -0.0, 0.5-2**-54, float("inf"), 2**64,
                               2**64, 2**63, 2**64-2048], strict=True):
        assert data[a] == struct.pack("<d", value), hex(a)
    for a, op in {
        0x3693be1: "mov r13, r8", 0x3693e15: "mov rdx, r13",
        0x3693dff: "mov rcx, qword ptr [rsp + 0x90]",
        0x3693be7: "mov qword ptr [rsp + 0x10], rdx",
        0x3693e18: "call 0x3f10820", 0x3693e20: "je 0x369434f",
        0x3693e55: "mulsd xmm0, xmm1", 0x63efe58: "addsd xmm0, xmm1",
        0x3693ecf: "adc r15, 0", 0x3693ed3: "mov rdi, qword ptr [rsp + 0x90]",
        0x3693edb: "mov rsi, qword ptr [rsp + 0x10]", 0x3693ee0: "mov rdx, r15",
        0x3693ee3: "call 0x3be2a50", 0x3693ef5: "je 0x3693f01",
        0x3693efc: "div rcx", 0x3693eff: "jmp 0x3693f08", 0x3693f06: "div ecx",
        0x3693f08: "inc rax", 0x3693f12: "cmove rax, rsi", 0x3693f16: "mul rcx",
        0x3693f19: "jo 0x3693f1e", 0x3693f22: "adc rsi, 0",
        0x3693f26: "mov qword ptr [rsp + 0x18], rsi",
        0x3be2ae3: "mov eax, 0x3e8", 0x3be2c71: "movzx edx, byte ptr [rdi + rcx + 0x49]",
        0x3be2c7d: "sub dl, byte ptr [rdi + rcx + 0x48]",
    }.items():
        assert ops[a] == op, hex(a)


def object_evidence(path):
    with path.open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        sym, = [s for s in symtab.iter_symbols() if "12through_tick17h" in s.name
                and s["st_info"]["type"] == "STT_FUNC"]
        sec = elf.get_section(sym["st_shndx"])
        assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
        print("through_tick ET_REL", sec.data_size, sec.data().hex())
        names = []
        for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
            ref = symtab.get_symbol(r["r_info_sym"])
            name = ref.name or elf.get_section(ref["st_shndx"]).name
            names.append(name)
            print(hex(r["r_offset"]), describe_reloc_type(r["r_info_type"], elf),
                  name, r["r_addend"])
        assert "round" in names and any("6prefix" in x for x in names)
        assert any("10price_tick" in x for x in names)


def differential(exe, factor, bias):
    # Positive compiler-builtins path: add signed predecessor of 1/2, clear
    # fractional bits. A decimal digit count replaces the helper's branch tree.
    maximum = 2**64 - 1
    inputs = set(range(1, 201))
    for p in [2**k for k in (32, 52, 53, 63, 64)] + [10**k for k in range(5, 20)]:
        for center in (p, p * 100 // 98):
            inputs.update(x for x in range(center-4, center+5) if 0 < x <= maximum)
    cases = [(n, diff, fixed) for n in sorted(inputs)
             for diff, fixed in [(0, 0), (1, 0), (5, 0), (19, 0), (20, 0), (0, 1)]]
    stdin = "".join(f"{n} {d} {f}\n" for n, d, f in cases)
    out = subprocess.check_output([exe], input=stdin, text=True)
    aligned = wide = 0
    for (n, d, fixed), line in zip(cases, out.splitlines(), strict=True):
        price = max(1, int(float(n) * factor + bias))
        tick = 1000 if fixed else 10**min(d, max(0, len(str(price))-5))
        expected = (price, tick, min(maximum, price + tick - price % tick))
        assert tuple(map(int, line.split())) == expected, (n, d, fixed, expected, line)
        aligned += price % tick == 0
        wide += max(price, tick) >= 2**32
    print("vectors", len(cases), "aligned", aligned, "wide", wide, "stdout", sha(out.encode()))


def replay():
    factor, bias = static()
    for path in [SRC / x for x in ("Cargo.toml", "Cargo.lock", "lib.rs", "tick.rs")] + [
            Path("src/l1-shared/src/hyperliquidity.rs")]:
        print(path, sha(path.read_bytes()))
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    Path("work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        build = Path(tmp).resolve()
        env = dict(os.environ, CARGO_TARGET_DIR=str(build), CARGO_BUILD_JOBS="2")
        args = ["--offline", "--locked", "--quiet", "--manifest-path", str(SRC/"Cargo.toml")]
        for flags in [[], ["--release"]]:
            result = subprocess.check_output(["cargo", "+1.95.0", "test", *args, *flags],
                                             text=True, env=env)
            print(flags or ["debug"], *[s.split("; finished")[0] for s in result.splitlines()
                                        if s.startswith("test result:")])
        subprocess.run(["cargo", "+1.95.0", "rustc", *args, "--release", "--lib", "--",
                        "--emit=obj,link"], check=True, env=env)
        release = build/"release"
        obj, = (release/"deps").glob("node115_scale_zero_caller-*.o")
        object_evidence(obj)
        exe = build/"driver"
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-O", str(HERE/"probe.rs"),
                        "-L", f"dependency={release}/deps", "--extern",
                        f"node115_scale_zero_caller={release}/libnode115_scale_zero_caller.rlib",
                        "-o", exe], check=True)
        differential(exe, factor, bias)


if __name__ == "__main__":
    replay()
