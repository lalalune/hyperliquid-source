"""MIT. RE-002 #11388. Decode #115, execute only the independent Rust model."""
import contextlib
from collections import Counter
import io
from pathlib import Path
import runpy
import subprocess
import tempfile

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    p = runpy.run_path(str(here.parent / "error-dispatch/replay.py"))
print(*log.getvalue().splitlines()[:2], sep="\n")
body = p["poll"]
base = min(body)
raw = p["read"](0x250758, 272)
print("LSDA 0x250758", raw.hex())
assert raw[:7] == bytes.fromhex("ff9b8802018202")
assert raw[265:] == b"\x7f" + bytes(6)
fields = iter(raw[7:265])


def uleb():
    v = next(fields)
    if v < 128:
        return v
    high = next(fields)
    assert high < 128
    return v - 128 + 128 * high


rows = []
while True:
    try:
        lo = base + uleb()
    except StopIteration:
        break
    n, pad, action = uleb(), uleb(), uleb()
    assert lo in body and (not pad or base + pad in body)
    assert not rows or rows[-1][1] <= lo
    rows.append((lo, lo+n, base+pad if pad else 0, action))
print("decoded rows", len(rows))
for lo, hi in [(base, base+59), (0x2a201c1, 0x2a201ce), (0x2a20442, 0x2a2046a),
               (0x2a2053a, 0x2a20558), (0x2a218b8, 0x2a218c0), (0x2a218cc, 0x2a218d4),
               (0x2a218fe, 0x2a21908), (0x2a2192e, 0x2a21964), (0x2a21972, 0x2a21989),
               (0x2a21c67, 0x2a21c6d)]:
    p["show"](body, lo, hi)


def landing(site):
    ins = body[site]
    assert ins.mnemonic == "call"
    pc = site + ins.size - 1
    row, = [r for r in rows if r[0] <= pc < r[1]]
    print(hex(site), *map(hex, row))
    return row[2:]


sites = [0x2a201c9, 0x2a20457, 0x2a20547, 0x2a20553]
pads = []
for site, callee in zip(sites, [0x2a06530, 0x2a0acc0, 0x29e7380, 0x29e4c10]):
    p["check"](body, site, f"call {callee:#x}")
    pad, action = landing(site)
    assert action == 0
    pads.append(pad)
for site in [0x2a2193e, 0x2a2194f, 0x2a21977]:
    pad, action = landing(site)
    trap = body[pad]
    assert action == 1 and trap.mnemonic == "call" and pad+trap.size+trap.disp == 0x64df4c0
for addr, op in [(0x2a1fd34, "mov r13, rsi"), (0x2a1fd54, "mov qword ptr [rsp + 8], rsi"),
                 (0x2a20442, "lea r14, [r13 + 0x1d8]"), (0x2a20544, "mov rdi, r14"),
                 (0x2a2054c, "lea rdi, [r13 + 0x160]")]:
    p["check"](body, addr, op)


def trace(pc, state, code):
    events = []
    for _ in range(22):
        ins = code[pc]
        pc += ins.size
        op = ins.mnemonic + " " + ins.op_str
        if ins.mnemonic == "jmp":
            pc = ins.operands[0].imm
        elif ins.mnemonic == "cmp":
            assert ins.op_str.startswith("byte ptr [r13 + 0x2c8], ")
            equal = state == ins.operands[1].imm
        elif ins.mnemonic == "jne":
            if not equal:
                pc = ins.operands[0].imm
        elif op == "mov byte ptr [rax], 2":
            events.append("write2")
        elif ins.mnemonic == "call":
            events.append({0x29e7380: "child", 0x29e4c10: "tables",
                           0x29e99b0: "outer"}[ins.operands[0].imm])
            if events[-1] == "outer":
                return " ".join(events)
        else:
            assert op in ("mov qword ptr [rsp + 0x60], r14", "mov r15, rax",
                          "mov rdi, r14", "mov rax, qword ptr [rsp + 8]",
                          "lea rdi, [rax + 0x160]", "mov rax, qword ptr [rsp + 0x60]",
                          "mov rdi, qword ptr [rsp + 0x10]"), op
    raise AssertionError("no outer call")


with tempfile.TemporaryDirectory(dir="work") as tmp:
    exe = str(Path(tmp) / "routes")
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    subprocess.run(["rustc", "+1.95.0", "-O", str(here / "routes.rs"), "-o", exe], check=True)
    model = subprocess.check_output([exe], text=True).splitlines()
assert len(model) == 1024


def compare(routes, code):
    for i, pad in enumerate(routes):
        for state in range(256):
            assert trace(pad, state, code) == model[256*i + state], (i, state)


compare(pads, body)
for i, pad in enumerate(pads):
    print(hex(pad), Counter(model[256*i:256*i+256]))
p["reject"]("skip table release", compare, pads[:2] + [pads[3], pads[3]], body)
p["reject"]("repeat table release", compare, pads[:3] + [pads[2]], body)
addr = 0x2a21931
changed = bytearray(body[addr].bytes)
changed[-1] ^= 1
mutation, = p["decoder"].disasm(bytes(changed), addr)
p["reject"]("state 3 -> 2", compare, pads, {**body, addr: mutation})
print("PASS 1024 conditional traces, 3 controls")
