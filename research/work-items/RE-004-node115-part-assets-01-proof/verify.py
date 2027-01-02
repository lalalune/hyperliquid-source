"""Static differential for the first PDI lookup. Run at repository root."""
import collections
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs

sys.path.insert(0, "tools")
import quantities_dispatch115 as q

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = q.load_image(expected=digest)
print("RE-004 #3908 node115", digest, "capstone", cs.__version__)
print("python3 research/work-items/RE-004-node115-part-assets-01-proof/verify.py")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
producer, caller, consumer = 0x22b3160, 0x2913750, 0x2bee760
for start, end in [(producer, 0x22b3298), (caller, 0x2914169), (consumer, 0x2beecce)]:
    assert image.exact_fde(start) == (start, end)
    data = image.blob[image.offset(start):image.offset(end-1)+1]
    rows = {r.address: r for r in md.disasm(data, start)}
    assert sum(r.size for r in rows.values()) == end-start
    jumps = [r.operands[0].imm for r in rows.values()
             if r.group(cs.CS_GRP_JUMP) and r.operands[0].type == cs.CS_OP_IMM]
    assert all(t in rows for t in jumps if start <= t < end)
    print(f"FDE {start:x}..{end:x}", len(data), hashlib.sha256(data).hexdigest(),
          "instructions", len(rows), "local direct jumps", sum(t in rows for t in jumps))
    code.update(rows)

for site, target in [(0x2913ee4, producer), (0x2913f35, consumer), (0x2bee7b5, 0x44e0810)]:
    r = code[site]
    assert r.mnemonic == "call" and r.operands[0].imm == target
for pc, ins in code.items():
    if (0x22b31f0 <= pc <= 0x22b3214 or 0x2913eb4 <= pc <= 0x2913f3a
            or 0x2bee771 <= pc <= 0x2bee832 or pc == 0x2beebd5):
        print(f"{pc:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}".rstrip())

limit = (1 << 64) - 1
state = q.HEAP_BASE
obj, buf, row, root = [state + n for n in (0x1000, 0x2000, 0x3000, 0x4000)]
exits = {0x2beebd5: "Reject", 0x2bee834: "Absent", 0x2beea93: "Hit",
         0x2beeac1: "LeafMiss", 0x2bee82d: "Descend"}


def trace(machine, case):
    base, i, count, present, height, *keys = case
    mem = machine.memory
    mem.reset(0x5000)
    # Enter at the last producer iteration after successful preceding stores.
    regs = machine.regs = [0] * 16
    regs[q.RSI], regs[q.RCX], regs[q.R8] = obj, i, limit-i
    regs[q.R14], regs[q.RSP] = buf, q.STACK_TOP-0x100
    mem.write(obj+0x50, 8, base)
    mem.write(state+0x7d0, 8, count)
    # Anchor the selected row in the synthetic heap even for very large IDs.
    mem.write(state+0x7c8, 8, row - ((base*10000+i)//10000)*0x510)
    mem.write(row+0x4c8, 8, root if present else 0)
    mem.write(row+0x4d0, 8, height)
    mem.write(root+0x62, 2, len(keys))
    for j, key in enumerate(keys):
        mem.write(root+8+8*j, 8, key)
    pc = 0x22b31f0
    for _ in range(300):
        if pc == 0x22b3216:
            # Skip vector return and caller setup. Replay the actual load and call.
            regs[q.RBP], regs[q.R15], regs[q.R14] = buf, i*8, state
            pc = 0x2913f29
        if pc == consumer:
            word = regs[q.RSI]
        if pc in exits:
            kind = exits[pc]
            if kind == "Reject":
                return f"{word} Reject"
            suffix = "" if kind == "Absent" else f"({regs[q.RDI]})"
            return f"{word} {regs[q.R14]} {regs[q.R15]} {kind}{suffix}"
        assert pc in code
        if pc not in machine.cache:
            machine.cache[pc] = q.decode(machine.read_code, pc)
        ins = machine.cache[pc]
        assert ins.next == pc + code[pc].size
        pc = machine.step(ins)
    raise RuntimeError("trace did not terminate")


def interpreter(patches=None):
    for pc, byte in (patches or {}).items():
        if not (isinstance(pc, int) and pc >= 0 and isinstance(byte, int) and 0 <= byte <= 255):
            raise ValueError("invalid patch %r: %r" % (pc, byte))
    m = q.Machine(image, patches)
    m.real = {consumer}
    m.calls[0x44e0810] = lambda _: None
    return m


cases = []
for word in (0, 1, 9999, 10000, 10001, 19999, 20000, 20001,
             2**63-1, 2**63, 2**63+1, limit-1, limit):
    quotient, i = divmod(word, 10000)
    origins = [(quotient, i)]
    if quotient:
        origins.append((quotient-1, i+10000))
    for base, index in origins:
        for count in (quotient, quotient+1):
            cases.append((base, index, count, 0, 0))
            for height in (0, 1, 3):
                for keys in ([], [word], [0, 1, 9999, 10000, 20000, 2**63, limit],
                             list(range(11)), [limit], [0], [0, 20000]):
                    cases.append((base, index, count, 1, height, *keys))

rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = tmp + "/libnode115_quantity_preparation.rlib"
    flags = ["--edition=2021", "-O", "-C", "overflow-checks=yes"]
    subprocess.run(rust + flags + ["--crate-type=rlib", "--crate-name=node115_quantity_preparation",
                   "src/node115-quantity-preparation/lib.rs", "-o", lib], check=True)
    lookup = tmp + "/libpdi_lookup.rlib"
    dep = ["--extern", "node115_quantity_preparation="+lib]
    unit = ["src/node115-quantity-preparation/pdi_lookup.rs"]
    subprocess.run(rust + flags + dep + unit + ["--test", "-o", tmp+"/tests"], check=True)
    tests = subprocess.check_output([tmp+"/tests", "--test-threads=1"], text=True)
    print("\n".join(line for line in tests.splitlines() if line.startswith("test tests::")))
    subprocess.run(rust + flags + dep + unit + ["--crate-type=rlib", "-o", lookup], check=True)
    subprocess.run(rust + flags + dep + [packet/"driver.rs", "--extern", "pdi_lookup="+lookup,
                   "-L", tmp, "-o", tmp+"/driver"], check=True)
    inputs = "".join(" ".join(map(str, c))+"\n" for c in cases)
    actual = subprocess.check_output([tmp+"/driver"], input=inputs, text=True).splitlines()

machine = interpreter()
results = collections.Counter()
for case, result in zip(cases, actual, strict=True):
    expected = trace(machine, case)
    assert result == expected, (case, result, expected)
    results[result.split()[-1].split("(")[0]] += 1
assert set(results) == set(exits.values())
print("matched", len(actual), dict(results))
for pc, old, new, case in [
    (0x2bee790, 0x83, 0x87, (1, 10000, 2, 0, 0)),  # jae -> ja
    (0x2bee7fc, 0x97, 0x92, (1, 10000, 3, 1, 1, 0, 20000)),  # seta -> setb
]:
    assert image.blob[image.offset(pc)] == old
    original = actual[cases.index(case)]
    mutated = trace(interpreter({pc: new}), case)
    assert original != mutated
    print(f"corrupt {pc:x} {old:02x}->{new:02x}", case, original, "=>", mutated)
