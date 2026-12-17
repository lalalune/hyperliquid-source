"""Static #115 cap-gate extraction and independent Rust output comparison."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import tempfile
from collections import Counter

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SRC = ROOT / "src/node115-priority-three/element-builder/src/lib.rs"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLERS = [
    (0x28cd7a0, 0x28d8ac4, 0x28d789c, 0x28d7994, 0x28d7d04),
    (0x538cd30, 0x5397b4d, 0x539693e, 0x5396a36, 0x5396dac),
    (0x5397b50, 0x53a296d, 0x53a175e, 0x53a1856, 0x53a1bcc),
]
LIMIT = (2**64 - 1) // 20
ROWS = list(itertools.product((None, 0, LIMIT-1, LIMIT, 2**63, 2**64-1), repeat=4))
SENTINEL = b"\xa5" * 16


def rust_outputs():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        lib = Path(tmp) / "libbuilder.rlib"
        exe = Path(tmp) / "probe"
        flags = ["rustc", "+1.95.0", "--edition=2024", "-O"]
        subprocess.run(flags + ["--crate-type=rlib", "--crate-name=node115_element_builder",
                                SRC, "-o", lib], check=True)
        subprocess.run(flags + [HERE / "probe.rs", "--extern", f"node115_element_builder={lib}",
                                "-o", exe], check=True)
        data = "".join(" ".join("-" if x is None else str(x) for x in row) + "\n" for row in ROWS)
        return [bytes.fromhex(s) for s in subprocess.check_output([exe], text=True, input=data).splitlines()]


def check_frames():
    frames = {(lo, hi) for lo, hi, *_ in CALLERS} | {(0x36a1330, 0x36a1c1b), (0x369f950, 0x369ff0e)}
    with subprocess.Popen(["readelf", "-wf", NODE], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if " FDE cie=" in line and " pc=" in line:
                frames.discard(tuple(int(x, 16) for x in line.split(" pc=")[1].split()[0].split("..")))
    assert proc.returncode == 0 and not frames, frames
    with subprocess.Popen(["readelf", "-rW", NODE], stdout=subprocess.PIPE, text=True) as proc:
        refs = [s.split()[2:] for s in proc.stdout if s.startswith("00000000064e6c08 ")]
    assert proc.returncode == 0 and refs == [["R_X86_64_RELATIVE", "36a1330"]]
    print("5 FDEs verified, 0x64e6c08 RELATIVE -> 0x36a1330")


def extract(code, spec, verbose):
    lo, hi, start, join, call = spec
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {a: (n, m, o) for a, n, m, o in cs.disasm_lite(code, lo)}
    assert sum(n for n, _, _ in ins.values()) == hi-lo and join in ins
    first = lo == CALLERS[0][0]
    borrow = "r14" if first else "rbp"
    ut, uv, st = ("0x398", "0x3a8", "0x228") if first else ("0x2e8", "0x3d0", "0x210")
    pc = start

    def take(m, operand=None):
        nonlocal pc
        n, op, args = ins[pc]
        assert op == m and (operand is None or args == operand), (hex(pc), op, args, m, operand)
        if verbose:
            print(f"{pc:x} {op} {args}")
        pc += n
        return args

    def condition(value, tag, reg="cl"):
        take("cmp", value + ", rax")
        take("seta", reg)
        take("and", reg + ", " + tag)
        take("cmp", reg + ", 1")

    def rejection(extra):
        take("mov", "rax, qword ptr [rsp + 8]")
        out = bytearray(SENTINEL)
        for dst, pos, width in [("word ptr [rax + 6]", 6, 2), ("dword ptr [rax + 2]", 2, 4),
                                ("word ptr [rax]", 0, 2), ("qword ptr [rax + 8]", 8, 8)][:4 if extra else 3]:
            lhs, rhs = take("mov").split(", ")
            assert lhs == dst
            out[pos:pos+width] = int(rhs, 0).to_bytes(width, "little")
        take("jmp", hex(join))
        return bytes(out)

    dst, imm = take("movabs").split(", ")
    assert dst == "rax"
    take("dec", "rax")
    threshold = int(imm, 0) - 1
    condition("r13", "byte ptr [rsp + 0x18]")
    second = int(take("jne"), 0)
    shared = pc
    short = rejection(False)
    assert pc == second
    condition("r12", "r14b" if first else "bpl")
    users = int(take("jne"), 0)
    long = rejection(True)
    pc = users
    condition("qword ptr [rsp + 0x238]", f"byte ptr [rsp + {st}]")
    take("je", hex(shared))
    condition(f"qword ptr [rsp + {uv}]", f"byte ptr [rsp + {ut}]", "al")
    take("je", hex(shared))
    assert pc in ins and pc < call
    # Bind operands to the four tag/value pairs in the upsert patch at rsp+0x20.
    # Check the fallthrough corridor, assuming the two conversion checks succeed.
    for begin, end, branches in [(pc, call - 0x87, ["call", "jne", "call", "jne", "call"]),
                                 (call - 0x37, call, [])]:
        flow = []
        cursor = begin
        while cursor < end:
            size, op, args = ins[cursor]
            if op.startswith(("j", "ret", "call")):
                flow.append(op)
                if op == "jne":
                    assert int(args, 0) in ins and int(args, 0) > call
            cursor += size
        assert cursor == end and flow == branches, flow
    pc = call - 0x87
    for offset, source in zip(range(0x48, 0x88, 8), [borrow, "r12", "0x18", "r13", ut, uv, st, "0x238"]):
        if source.startswith("0x"):
            take("mov", f"rax, qword ptr [rsp + {source}]")
            source = "rax"
        take("mov", f"qword ptr [rsp + {offset:#x}], {source}")
    assert pc == call - 0x37
    pc = call - 0x15
    take("lea", "rcx, [rsp + 0x20]")
    take("mov", "rsi, qword ptr [rsp + " + ("0x3a0]" if first else "0x398]"))
    take("mov", "rdx, qword ptr [rsp + " + ("0x3e0]" if first else "0x2e0]"))
    assert pc == call
    take("call", f"qword ptr [rip + {0x64e6c08-call-6:#x}]")

    outputs = []
    for row in ROWS:
        # SETA after the unsigned comparison, AND with the Option tag.
        outputs.append(next((out for i, out in [(1, short), (0, long), (3, short), (2, short)]
                             if row[i] is not None and row[i] > threshold), SENTINEL))
    return outputs


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    with NODE.open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
        print("RE-006 #3915 node115", SHA, "capstone", capstone.__version__)
        check_frames()
        elf = ELFFile(f)
        rust = rust_outputs()
        print("Rust prefix counts", dict(Counter(x.hex() for x in rust)))
        for spec in CALLERS:
            lo, hi, start, _, call = spec
            f.seek(next(elf.address_offsets(lo, hi-lo)))
            code = f.read(hi-lo)
            expected = extract(code, spec, lo == CALLERS[0][0])
            assert expected == rust
            # Change the low byte of the qword-store immediate from 1 to 2 in memory.
            at = start + 0x65 - lo
            assert code[at:at+4] == b"\x01\0\0\0"
            bad = extract(code[:at] + b"\x02" + code[at+1:], spec, False)
            errors = sum(a != b for a, b in zip(bad, rust, strict=True))
            assert errors == 324
            print(f"{lo:#x}..{hi:#x} gate={start:#x} call={call:#x} matches={len(rust)} "
                  f"mutant@{lo+at:#x} 01->02 mismatches={errors}")


if __name__ == "__main__":
    main()
