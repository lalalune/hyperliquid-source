"""RE-009 static loader boundary and Rust ownership controls."""
from pathlib import Path
import hashlib
import subprocess
import sys
import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_REG_RIP

target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-009 #115", digest, sys.version.split()[0], cs.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
fde = Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8")
for start, end, entry in [(0x3c13520, 0x3c13609, 0x12433a0), (0x3c13610, 0x3c136ed, 0x12433d8)]:
    row = f"{start:#x}\t{end:#x}\t{end-start}\t.text\t{entry:#x}"
    assert row in fde
    print(row)
slots = {}
for line in subprocess.check_output(["readelf", "-rW", target], text=True).splitlines():
    parts = line.split()
    if parts and parts[0] in ("00000000064e9628", "00000000064e73a0", "00000000064e9630",
                              "00000000064df4a0", "00000000064df480", "00000000064df508"):
        print(line)
        slots[int(parts[0], 16)] = (int(parts[3], 16) if parts[2] == "R_X86_64_RELATIVE" else parts[4])

ranges = [(0x3c128a2, 0x3c128b5), (0x3c13520, 0x3c13609), (0x3c13656, 0x3c1369f)]


def check(blob, verbose=False):
    ins = {}
    for a, b in ranges:
        for i in md.disasm(blob[a-4096:b-4096], a):
            ins[i.address] = i
            if verbose:
                print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())
        assert i.address+i.size == b

    def call(pc):
        i = ins[pc]
        assert i.mnemonic == "call"
        op = i.operands[0]
        if op.type == X86_OP_IMM:
            return op.imm
        assert op.mem.base == X86_REG_RIP
        return slots[i.address+i.size+op.mem.disp]

    assert call(0x3c128a2) == 0x3c13520
    assert call(0x3c13536) == 0x422e410
    assert ins[0x3c1353b].op_str == "rax, 1"
    assert ins[0x3c1353f].mnemonic == "jne" and ins[0x3c1353f].operands[0].imm == 0x3c13587
    assert [call(pc) for pc in (0x3c13552, 0x3c1355f, 0x3c13577)] == [0x635de30, 0x3932230, 0x635de30]
    assert call(0x3c135e2) == 0x3d13a40 and call(0x3c135f5) == 0x635de30
    assert [call(pc) for pc in (0x3c135c2, 0x3c13665, 0x3c13670, 0x3c13689, 0x3c13699)] == [
        0x3c13610, 0x3c2e860, 0x6355830, "memcpy@GLIBC_2.14", 0x635de30]
    assert ins[0x3c135cb].op_str == "eax, eax" and ins[0x3c135cb].mnemonic == "xor"


check(data, True)
for va in (0x3c1353e, 0x3c1353f, 0x3c13537):
    changed = bytearray(data)
    changed[va-4096] ^= 1
    try:
        check(changed)
    except AssertionError:
        print("rejected bit flip", hex(va))
    else:
        raise AssertionError(hex(va))

for mode in ("", " --release"):
    cmd = ("cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml"
           " --test state_restore_verify" + mode + " -- --show-output --test-threads=1")
    print(cmd)
    out = subprocess.check_output(cmd.split(), text=True)
    traces = [line for line in out.splitlines() if line.startswith("decode panic=")]
    assert len(traces) == 2
    for line in traces:
        print(line)
        assert line.endswith('"drop:ctx", "drop:found:cp-7"]') and "materialize" not in line
    print(next(line for line in out.splitlines() if line.startswith("test result:")))
