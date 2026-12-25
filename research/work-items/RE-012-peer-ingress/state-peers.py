"""RE-012 #115 static projection of the startup discovery caller, no target execution."""
import hashlib
import sys
from pathlib import Path

items = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(items / "RE-012-node115-nonvalidator-mode2-startup-route"))
import verify as target

sys.path.insert(0, str(items / "RE-012-node115-local-status-round"))
from projection import F, S, SP, V, path
from bole_rate115 import Machine, RAX, RBX, RDI, RDX, RSI, RSP, load_image

image = load_image()
assert hashlib.sha256(image.blob).hexdigest() == target.DIGEST
print(target.DIGEST, target.capstone.__version__)
elf = target.Elf(image.blob)
_, fdes, _ = target.fde_extents(image.blob)
start = 0x2AD7140
end = next(fde["end"] for fde in fdes if fde["start"] == start)
print("FDE", hex(start), hex(end), hashlib.sha256(elf.read(start, end - start)).hexdigest())
code = target.decode(elf, start, end)
for pc, dest in [
    (0x2ADACC4, 0x2AE0100), (0x2ADBA07, 0x5ACBAE0), (0x2ADBA40, 0x2486360),
    (0x2ADBCA9, 0x2A90A50), (0x2ADBCBD, 0x2AD7790), (0x2AD7793, 0x2CAD810),
    (0x2AD778B, 0x2486360),
]:
    assert code[pc].operands[0].imm == dest
for lo, hi in [
    (0x2AD718C, 0x2AD71B6), (0x2AD7770, 0x2AD7798),
    (0x2AD7AC4, 0x2AD7AF7), (0x2AD7CCF, 0x2AD7CDB),
    (0x2ADAC5F, 0x2ADAD43), (0x2ADAD7B, 0x2ADADD6),
    (0x2ADB643, 0x2ADB71E), (0x2ADB945, 0x2ADBA45),
    (0x2ADBC26, 0x2ADBCD0),
]:
    for addr in sorted(a for a in code if lo <= a < hi):
        op = code[addr]
        print(hex(addr), op.bytes.hex(), (op.mnemonic + " " + op.op_str).strip())


def project(enabled, ip, result, variant, size, rows, patch=None):
    m = Machine(image, patch or {})
    r, put, get = m.regs, m.memory.write, m.memory.read
    sp = SP - 0x2000
    r[RBX], r[RSP] = F, sp
    put(F + 0x38, 8, S)
    put(S + 0x40, 1, enabled)
    put(S + 0x41, 1, 1 - enabled)
    path(m, 0x2AD718C, 0x2AD71B6)
    # Use the actual selected-word store. The queue shuffle is covered separately.
    r[RAX] = ip
    path(m, 0x2AD7AF4, 0x2AD7AF7)
    path(m, 0x2AD7CCF, 0x2AD7CDB)
    # Enter the ordinary error arm after lock release.
    if path(m, 0x2ADAC5F, 0x2ADBC85, 0x2ADACC4) == 0x2ADBC85:
        return ("wait",)
    request = r[RSI]
    assert request == F + 0x70
    key = (get(request, 8), get(get(request + 0x18, 8), 4))
    # Model the RPC poll output. Flat rows start at index 2 in a four-slot ring.
    put(sp + 0x350, 1, result)
    for i, word in enumerate((variant, 4, V, 2, size)):
        put(sp + 0x358 + 8 * i, 8, word)
    stop = path(m, 0x2ADACC9, 0x2ADBD7D, 0x2ADB605, 0x2ADADD6, 0x2ADBA07)
    if stop != 0x2ADBA07:
        return key + ({0x2ADBD7D: "pending", 0x2ADB605: "rpc-error",
                       0x2ADADD6: "wrong-variant"}[stop],)
    assert (r[RDI], r[RSI]) == (sp + 0x910, sp + 0x350)
    assert get(sp + 0x1308, 8) == size
    ring = tuple(get(r[RSI] + 8 * i, 8) for i in range(5))
    first = min(size, 2)
    head = 2 if size else 0
    assert ring == (2, V + 24 * head, V + 24 * (head + first), V, V + 24 * (size - first))
    # Supply only the output of the separately tested flag selector.
    put(sp + 0x918, 8, V)
    put(sp + 0x920, 8, rows)
    length = "no-append"
    if path(m, 0x2ADBA1A, 0x2ADBC26, 0x2ADBA40) == 0x2ADBA40:
        assert (r[RDI], r[RSI]) == (F, V)
        length = r[RDX] - r[RSI]
    path(m, 0x2ADBC85, 0x2ADBCA9)
    return key + (length, hex(get(F + 0x60, 8)))


cases = []
for ip in [0x070200C0, 0x090200C0]:
    for enabled in (0, 1):
        for result, variant in [(0x45, 4), (0x2F, 4), (0x44, 3), (0x44, 4)]:
            for size, rows in [(0, 0), (1, 1), (3, 0), (3, 1), (3, 3)]:
                args = enabled, ip, result, variant, size, rows
                answer = project(*args)
                if not enabled:
                    expected = ("wait",)
                elif result == 0x45:
                    expected = (1, ip, "pending")
                elif result != 0x44:
                    expected = (1, ip, "rpc-error")
                elif variant != 4:
                    expected = (1, ip, "wrong-variant")
                else:
                    expected = (1, ip, rows * 4 if size else "no-append", "0x4014000000000000")
                assert answer == expected
                print(args, answer)
                cases.append((args, answer))

for pc, mask in [
    (0x2AD71AB, 1), (0x2ADAC6B, 1), (0x2ADAC91, 1),
    (0x2ADADBA, 1), (0x2ADBA22, 1), (0x2ADBA3C, 0xC0), (0x2ADBC8D, 1),
]:
    old = elf.read(pc, 1)[0]
    changed = sum(project(*args, {pc: old ^ mask}) != actual for args, actual in cases)
    print("control", hex(pc), hex(old), hex(old ^ mask), changed, "of", len(cases))
    assert changed > 0
