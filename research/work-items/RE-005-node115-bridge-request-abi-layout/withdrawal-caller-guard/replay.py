"""Static caller projection versus independently compiled Rust. Run from repo root."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
sys.path.insert(0, "tools")
from bridge_caller_source_fields_115 import collect, TAG5_SPANS

here = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
result = collect(target)
print(result["target"], result["analysis"])
print(result["functions"][-1], result["outer_helper"], result["tagged_constructor"])
subprocess.run([sys.executable, here.parent / "verify.py"], check=True)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ops = {}
for va, _, _, raw, mnemonic, args in result["instructions"]:
    if 0x44d7210 <= va < 0x44d72f3 or 0x44d730e <= va < 0x44d731c:
        print(hex(va), raw, mnemonic, args)
        ops[va] = next(md.disasm(bytes.fromhex(raw), va))

def projection():
    assert ops[0x44d727a].op_str == "r13, rcx"
    branch = ops[0x44d727d]
    assert branch.mnemonic == "jae" and branch.operands[0].imm == 0x44d730e
    assert ops[0x44d7313].op_str == "qword ptr [rbx + 8], r13"
    assert ops[0x44d7289].op_str == "rbp, [r8 + 0x6c]"
    mapping = {}
    for src, dst, width, load, store in TAG5_SPANS:
        i, j = ops[load], ops[store]
        a, b = i.operands[1], j.operands[0]
        base = {"r8": 0, "rbp": ops[0x44d7289].operands[1].mem.disp}
        offset = base[i.reg_name(a.mem.base)] + a.mem.disp
        assert offset == src and a.size == b.size == width
        assert i.operands[0].reg == j.operands[1].reg and b.mem.disp == dst
        for n in range(width):
            mapping[dst+n] = offset+n
    return mapping

mapping = projection()
for va, index in [(0x44d727d, 1), (0x44d72ca, -1)]:
    original = ops[va]
    damaged = bytearray(original.bytes)
    damaged[index] ^= 1
    ops[va] = next(md.disasm(bytes(damaged), va))
    try:
        projection()
    except AssertionError:
        print("rejected mutation", hex(va), damaged.hex())
    else:
        raise ValueError("undetected corruption")
    ops[va] = original

limit = ops[0x44d7270].operands[1].imm
tag = ops[0x44d730e].operands[1].imm
print("limit", hex(limit), "error", hex(tag))
def expected(row):
    record = bytes(row[mapping[n]] if n in mapping else 0 for n in range(64))
    if int.from_bytes(record[48:56], "little") >= limit:
        return tag.to_bytes(2, "little") + record[48:56]
    # Reviewed head/tail rules from parent packet. Padding is never consumed.
    fields = [bytes([160]), record[1:21], record[21:41], record[48:56][::-1],
              record[56:64][::-1], bytes([17])]
    return b"".join(x.rjust(32, b"\0") for x in fields) + b"requestWithdrawal".ljust(32, b"\0")

rows = [x.to_bytes(8, "little") + bytes(range(8,128))
        for x in (0, limit-1, limit, limit+1, 2**63, 2**64-1)]
rows.extend((1 << n).to_bytes(128, "little") for n in range(1024))
answers = [expected(row) for row in rows]
print("accepted", sum(len(x)==224 for x in answers), "total", len(rows))
print("last included", answers[1].hex(), "first excluded", answers[2].hex())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    for opt in ("0", "3"):
        lib = Path(tmp) / "libabi.rlib"
        exe = Path(tmp) / "probe"
        cmd = ["rustc", "--edition=2021", "-C", "opt-level="+opt]
        subprocess.run(cmd + ["--crate-type=rlib", "--crate-name=node115_bridge_request_abi",
                       "src/node115-bridge-request-abi/src/lib.rs", "-o", lib], check=True)
        subprocess.run(cmd + [here/"probe.rs", "--extern", f"node115_bridge_request_abi={lib}",
                              "-o", exe], check=True)
        output = subprocess.check_output([exe], input=b"".join(rows))
        assert output == b"".join(answers)
        print("opt", opt, "equal", len(output), hashlib.sha256(output).hexdigest())
