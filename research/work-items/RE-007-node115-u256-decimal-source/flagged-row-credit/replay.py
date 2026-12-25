"""Static #115 edge checks and reconstructed Rust only. Run at repo root."""
import hashlib
from pathlib import Path
import struct
import subprocess as sp
import tempfile

import capstone

packet = Path(__file__).parent
target = Path("artifacts/node/115/hl-node")
b = target.read_bytes()
digest = hashlib.sha256(b).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #3908 #115", digest, capstone.__version__)
print(sp.check_output(["rustc", "-V"], text=True).strip())
for option, keys in [
    ("-wf", "2c71eb0 5486720 54897e0 2dc53e0 4dd2240 2dbbe70 4dc7560 2423900 4da5440 4524e40"),
    ("-rW", "6487460 64e4ea8"),
]:
    lines = sp.check_output(["readelf", option, target], text=True).splitlines()
    for key in keys.split():
        prefix = ("pc=" if option == "-wf" else "") + key.zfill(16)
        line, = [s for s in lines if prefix in s]
        print(line)
        if option == "-rW":
            assert line.split()[2:] == ["R_X86_64_RELATIVE", {"6487460":"435910", "64e4ea8":"4524e40"}[key]]
loc = b[0x6485460:0x6485478]
assert struct.unpack("<QQII", loc) == (0, 18, 835, 1)
path = b[0x435910:0x435922]
assert path == b"l1/src/qtys/mod.rs"
print("6487460", loc.hex(), "435910", path.hex(), path)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

def decode(va, end):
    code = b[va-4096:end-4096]
    ins = list(md.disasm(code, va))
    assert sum(i.size for i in ins) == len(code)
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    return ins

def rip(i):
    return i.address + i.size + i.disp

for va, loop, cold, pub, lookup, entry in [
    (0x2c73885, 0x2c736e0, 0x2c73bd1, 0x2dc53e0, 0x2dbbe70, 0x2423900),
    (0x54882ba, 0x5488110, 0x54885f3, 0x4dd2240, 0x4dc7560, 0x4da5440),
    (0x548b3fa, 0x548b250, 0x548b733, 0x4dd2240, 0x4dc7560, 0x4da5440),
]:
    hot = decode(va, va+0x59)
    slow = decode(cold, cold+0x25)
    assert [i.operands[0].imm for i in hot if i.mnemonic == "call"] == [pub, lookup, entry]
    assert hot[1].op_str == "byte ptr [rsp + 0x48], r14b"
    assert hot[6].op_str == "r14b, r14b"
    assert hot[7].mnemonic == "je" and hot[7].operands[0].imm == loop
    delta = hot[0].op_str.split(", ")[1]
    assert hot[-3].op_str == "rax, " + delta
    assert hot[-2].mnemonic == "jb" and hot[-2].operands[0].imm == cold
    assert hot[-1].op_str == "qword ptr [r14], rax"
    assert rip(slow[1]) == 0x6487460 and rip(slow[2]) == 0x64e4ea8
    assert slow[3].op_str.endswith(", " + delta)
    assert slow[4].operands[1].imm == -1 and slow[5].mnemonic == "cmovb"
    assert slow[-1].operands[0].imm == hot[-1].address

maximum = 2**64 - 1
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0", "3"):
        exe = tmp + "/rows"
        sp.run(["rustc", "--edition=2024", "-Copt-level="+opt, packet/"check.rs", "-o", exe], check=True)
        rows = sp.check_output([exe], text=True).splitlines()
        assert len(rows) == 7680
        counts = [0, 0, 0]
        for line in rows:
            flag, raw, old, slot, resolved, overflow, active = map(int, line.split())
            # Exact integer half after binary64 rounding at the converter.
            total = old + (int(float(raw)) // 2 if flag else 0)
            carry = total >> 64
            assert (slot, resolved, overflow, active) == (min(total, maximum), bool(flag), carry, bool(flag))
            counts[0] += carry
            counts[1] += slot != total % 2**64
            counts[2] += slot != min(old + (raw if flag else 0), maximum)
        assert all(counts)
        print("opt", opt, "matched", len(rows), "carry/wrapping errors/raw errors", counts, "interrupted write preserved")
