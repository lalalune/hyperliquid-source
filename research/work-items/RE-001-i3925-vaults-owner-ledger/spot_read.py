"""Static check: what the spot balance precompile 0x38e5d00 reads from the value 0x369a210 returns (node 115)."""
import runpy
from pathlib import Path

v = runpy.run_path(str(Path(__file__).resolve().parent / "verify.py"))
START = 0x38e5d00
ins = list(v["CS"].disasm_lite(v["read"](START, v["extents"][START] - START), START))
call = [k for k, (pc, n, op, arg) in enumerate(ins) if op == "call" and "rip" in arg
        and v["SLOT"].get(pc + n + int(arg.split("rip + ")[1].rstrip("]"), 16)) == 0x369a210]
if not (len(call) == 1):
    raise AssertionError(call)
k = call[0]
for pc, n, op, arg in ins[k - 2:k + 24]:
    print(hex(pc), op, arg)
text = [op + " " + arg for pc, n, op, arg in ins[k + 1:k + 24]]
if not ("mov r12, rax" in text):
    raise AssertionError()
if not ("mov rax, qword ptr [r12 + 8]" in text and "mov rcx, qword ptr [r12 + 0x10]" in text):
    raise AssertionError()
if not ("movzx edi, word ptr [rax + 0x1c2]" in text):
    raise AssertionError()
if not ("cmp rdx, qword ptr [rax + rsi*8 + 0x170]" in text and "shl r9d, 5" in text):
    raise AssertionError()
print("result: BTreeMap root/height at +8/+0x10 of the returned value; 11 u64 keys at node+0x168 (loop index starts at -1), len u16 at node+0x1c2, so 11 values of 0x20 bytes fill node+0x8..0x168")
