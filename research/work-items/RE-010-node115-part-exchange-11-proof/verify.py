"""Run from repository root. Only the independently built probe executes."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from
from subprocess import run
from tempfile import TemporaryDirectory

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
packet = Path(__file__).resolve().parent
src = Path("src/node115-outcome-account-projection")
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node #115", digest, "capstone", cs.__version__)
elf = ELFFile(BytesIO(data))
text = elf.get_section_by_name(".text")
eh = elf.get_section_by_name(".eh_frame")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(body, start):
    ins = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == len(body)
    edges = [i.operands[0].imm for i in ins.values()
             if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM]
    assert all(dest in ins for dest in edges)
    return ins


def body_at(fde, start, end):
    # CIE zPLR, R=0x1b (signed 4-byte PC-relative start).
    assert eh["sh_addr"] <= fde < eh["sh_addr"] + eh["sh_size"]
    off = eh["sh_offset"] + fde - eh["sh_addr"]
    size, back, rel, span = unpack_from("<IIiI", data, off)
    cie = off + 4 - back
    assert data[cie+4:cie+13] == bytes(4) + b"\x01zPLR"
    assert data[cie+23] == 0x1b and size >= 12
    assert (fde + 8 + rel, span) == (start, end-start)
    pos = text["sh_offset"] + start - text["sh_addr"]
    body = data[pos:pos+span]
    ins = decode(body, start)
    print(f"FDE {fde:x} [{start:x},{end:x}) {span}B {len(ins)} instructions", sha256(body).hexdigest())
    return body, ins


_, caller = body_at(0x1225540, 0x3914680, 0x3914878)
start = 0x38da9e0
body, ins = body_at(0x121f0cc, start, 0x38daf71)
xref = caller[0x391473f]
assert xref.mnemonic == "call" and xref.operands[0].imm == start


def show(i):
    print(f"{i.address:x} {i.bytes.hex():<18} {i.mnemonic} {i.op_str}")


show(xref)
for addr, i in ins.items():
    if addr in (0x38da9f1, 0x38da9f7, 0x38daaf1, 0x38daaf5, 0x38daafa,
                0x38daafe, 0x38dab08, 0x38dab0d, 0x38dab17, 0x38dac97,
                0x38daba7, 0x38dad1d) or any(a <= addr < b for a, b in (
                    (0x38dab2a, 0x38dab9f), (0x38dabbb, 0x38dabd4),
                    (0x38daca0, 0x38dad15), (0x38dad31, 0x38dad4c))):
        show(i)


def layout(d, base, hit, child):
    seq = [i for a, i in d.items() if base <= a <= child]
    seq = [i for i in seq if i.mnemonic != "nop"]
    assert [i.mnemonic for i in seq] == (
        "movzx lea lea mov xor mov add je cmp seta sbb add inc cmp je movzx "
        + ("test je" if base == 0x38dab40 else "cmp jne")
        + " jmp mov sub jb mov").split()
    assert seq[17].operands[0].imm == hit
    assert seq[14].operands[0].imm == seq[5].address
    assert seq[7].operands[0].imm == seq[19].address
    assert seq[3].operands[1].imm == -1
    key = seq[8].operands[1].mem
    edge = seq[-1].operands[1].mem
    assert key.scale == edge.scale == 8
    stride = -seq[11].operands[1].imm
    assert stride == seq[1].operands[1].mem.scale * (1 + seq[2].operands[1].mem.scale)
    loads = [i for a, i in d.items() if hit <= a < hit+14][:4]
    assert [i.mnemonic for i in loads] == ["sub", "add", "mov", "mov"]
    return [seq[0].operands[1].mem.disp, key.disp-key.scale,
            loads[1].operands[1].imm+stride, stride,
            loads[3].operands[1].mem.disp, edge.disp]


first = (0x38dab40, 0x38dabc1, 0x38dab95)
second = (0x38dacb5, 0x38dad38, 0x38dad0b)
params = layout(ins, *first)
assert params == layout(ins, *second)
print("both loops count/key/value/stride/held/edge", params)
with TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libprojection.rlib"
    exe = Path(tmp) / "probe"
    rust = ["rustc", "+1.95.0", "--edition=2024", "-O", "-Dwarnings"]
    run(rust + ["--crate-name=projection", "--crate-type=rlib", src/"lib.rs", "-o", lib], check=True)
    run(rust + [packet/"probe.rs", "--extern", f"projection={lib}", "-o", exe], check=True)
    print(run([exe, *map(str, params)], check=True, capture_output=True, text=True).stdout.strip())
    # Bypass digest guard. Shift the first loop key read by one qword.
    bad = bytearray(body)
    index = 0x38dab68 - start + 4
    assert bad[index] == 16
    bad[index] = 24
    changed = layout(decode(bytes(bad), start), *first)
    assert changed[1] == 16
    failure = run([exe, *map(str, changed)], capture_output=True, text=True)
    assert failure.returncode != 0 and "assertion" in failure.stderr
    print("corrupt cmp displacement +0x10 -> +0x18 rejected by Rust probe",
          failure.returncode, failure.stderr.split("assertion", 1)[1].splitlines()[0])
