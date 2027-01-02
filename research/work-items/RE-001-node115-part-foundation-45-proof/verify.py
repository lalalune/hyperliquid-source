"""Static #115 memory schedule and differential test of independently compiled Rust."""
import hashlib
import io
import platform
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY = "5bfa12c91507b12120e2bab824f10448a08e0ec6b88ad40d60c4e4e10f6da9d2"
N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
data = Path("artifacts/node/115/hl-node").read_bytes()
if not (hashlib.sha256(data).hexdigest() == SHA):
    raise AssertionError()
elf = ELFFile(io.BytesIO(data))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("RE-001 #115", SHA, platform.machine(), platform.python_version(),
      "capstone", cs.__version__, "pyelftools", elftools.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())


def read(section, va, size):
    s = elf.get_section_by_name(section)
    delta = va - s["sh_addr"]
    if not (0 <= delta <= s["sh_size"] - size):
        raise AssertionError()
    start = s["sh_offset"] + delta
    return data[start:start + size]


def frame(fde, va, size):
    length, back, rel, span = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    cie = fde + 4 - back
    # zR, DW_EH_PE_pcrel | DW_EH_PE_sdata4
    if not (read(".eh_frame", cie, 17) == bytes.fromhex("1400000000000000017a5200017810011b")):
        raise AssertionError()
    if not (length >= 13 and fde + 8 + rel == va and span == size):
        raise AssertionError()
    body = read(".text", va, size)
    ins = list(md.disasm(body, va))
    if not (sum(i.size for i in ins) == size):
        raise AssertionError()
    print(f"FDE {fde:#x} [{va:#x},{va+size:#x}) {len(ins)} instructions")
    return body, ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def schedule(ins):
    events = []
    for i in ins:
        if i.mnemonic == "lea":
            continue
        for op in i.operands:
            if op.type == cs.x86.X86_OP_MEM:
                if not (i.mnemonic == "mov" and not op.mem.index):
                    raise AssertionError()
                events.append((i.reg_name(op.mem.base), op.mem.disp, op.size, op.access))
    return events


for va, fde, caller, cfde in [
    (0x6321680, 0x102bdd4, 0x632b660, 0x102c4f4),
    (0x6330f50, 0x102c9e0, 0x6339d40, 0x102d110),
]:
    _, parent = frame(cfde, caller, 336)
    calls = [i for i in parent if i.mnemonic == "call" and
             i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm == va]
    if not ([i.address - caller for i in calls] == [0x5f, 0x75]):
        raise AssertionError()
    for i in calls:
        show(i)
    body, ins = frame(fde, va, 285)
    if not (hashlib.sha256(body).hexdigest() == BODY and len(ins) == 83):
        raise AssertionError()
    branches = [i for i in ins if i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL)
                or i.group(cs.CS_GRP_RET)]
    if not ([i.mnemonic for i in branches] == ["je", "ret"]):
        raise AssertionError()
    if not (branches[0].operands[0].imm == ins[-3].address):
        raise AssertionError()
    if not ([i.mnemonic for i in ins[-6:]] == ["test", "je", "mov", "pop", "pop", "ret"]):
        raise AssertionError()
    events = schedule(ins)
    if not (events == [
        ("rsi", 24, 8, 1), ("r9", 0, 8, 2), ("rsi", 16, 8, 1),
        ("r9", 8, 8, 2), ("rsi", 8, 8, 1), ("r9", 16, 8, 2),
        ("rsi", 0, 8, 1), *[("r9", k, 8, 2) for k in range(0, 32, 8)],
        ("rdi", 0, 4, 2)]):
        raise AssertionError()
    for i in ins:
        if i.mnemonic in ("mov", "bswap", "je", "test", "ret") and (
                "[" in i.op_str or i.address-va < 68 or i.address-va >= 275):
            show(i)


def model(buf, dst, flag, trace):
    # Prior packet proves arithmetic for any four loaded qwords. Reconstruct
    # those words from the evolving memory, including the preliminary stores.
    value = 0
    for j, (base, off, width, _) in enumerate(trace):
        if base == "rsi":
            word = buf[48 + off:48 + off + width][::-1]
            value |= int.from_bytes(word, "little") << (64 * (j // 2))
        elif base == "r9":
            chunk = word if j < 7 else (value % N).to_bytes(32, "little")[off:off+width]
            buf[dst+off:dst+off+width] = chunk
        elif flag != 255:
            buf[flag:flag+width] = (value >= N).to_bytes(width, "little")
    return buf


# Corrupt the displacement of the second temporary store, bypassing
# the digest check to exercise the semantic differential itself.
bad = bytearray(body)
if not (bad[0x30] == 8):
    raise AssertionError()
bad[0x30] = 9
mutated = schedule(md.disasm(bytes(bad), va))
if not (mutated[3] == ("r9", 9, 8, 2)):
    raise AssertionError()
cases = bytearray()
for x in [int.from_bytes(bytes(range(32)), "big"), 0, N-1, N, N+1, 2**256-1]:
    for dst in range(16, 81):
        for flag in [255, 0, *range(dst-3, dst+32)]:
            buf = bytearray(range(128))
            buf[48:80] = x.to_bytes(32, "big")
            cases.extend(bytes([dst, flag]) + buf)

with tempfile.TemporaryDirectory(dir="work") as tmp:
    exe = Path(tmp) / "probe"
    lib = Path(tmp) / "libnode115_scalar_reduction.rlib"
    rustc = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    subprocess.run([*rustc, "--crate-type=rlib", "--crate-name=node115_scalar_reduction",
                    "src/node115-scalar-reduction/lib.rs", "-o", lib], check=True)
    subprocess.run([*rustc, HERE/"probe.rs", "--extern", f"node115_scalar_reduction={lib}",
                    "-o", exe], check=True)
    result = subprocess.check_output([exe], input=cases)
count = len(cases) // 130
if not (len(result) == count * 160):
    raise AssertionError()
changed = rejected = 0
for k in range(count):
    dst, flag, *raw = cases[130*k:130*k+130]
    actual = result[160*k:160*k+128]
    snapshot = result[160*k+128:160*k+160]
    expected = model(bytearray(raw), dst, flag, events)
    if not (actual == expected):
        raise AssertionError((k, dst, flag))
    if flag == 255:
        changed += actual[dst:dst+32] != snapshot
        if dst == 48 and raw[48:80] == list(range(32)):
            print("in-place", actual[48:80].hex(), "snapshot", snapshot.hex())
    rejected += actual != model(bytearray(raw), dst, flag, mutated)
if not (changed and rejected):
    raise AssertionError()
print("full-buffer matches", count, "snapshot differences (null flag)", changed,
      "mutant mismatches", rejected)
