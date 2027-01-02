"""RE-005 #3907. Compare the real Rust crate with static #115 instruction semantics."""
from collections import Counter
import hashlib
import struct
from pathlib import Path
import subprocess
import sys

import capstone as cs

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = 0x5821720
FDE = {ENTRY: 0x5821933, 0x5821250: 0x5821335, 0x58225C0: 0x58226FC, 0x5822700: 0x582270E}
SLOTS = {0x64E6C38: 0x58225C0, 0x64E7F78: 0x5822700}
OUT = x.HEAP_BASE + 256
END = x.HEAP_BASE + x.HEAP_SIZE


def inspect(image):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    calls = {}
    bodies = {}
    for start, end in FDE.items():
        assert image.exact_fde(start) == (start, end)
        offset = image.offset(start)
        code = image.blob[offset:offset + end - start]
        rows = list(md.disasm(code, start))
        assert sum(i.size for i in rows) == len(code)
        addresses = bodies[start] = {i.address for i in rows}
        for index, i in enumerate(rows):
            if i.group(cs.CS_GRP_JUMP):
                if i.operands[0].type == cs.CS_OP_IMM:
                    assert i.operands[0].imm in addresses
                else:
                    lea = rows[index - 3]
                    assert lea.mnemonic == "lea" and lea.operands[1].mem.base == cs.x86.X86_REG_RIP
                    base = lea.address + lea.size + lea.operands[1].mem.disp
                    assert base == {0x58212B4: 0x935BDC, 0x5822624: 0x935C24}[i.address]
                    targets = [base + v for v in struct.unpack_from("<4i", image.blob, image.offset(base))]
                    assert set(targets) <= addresses
                    print(f"{i.address:#x} table {base:#x}", *map(hex, targets))
            if i.group(cs.CS_GRP_CALL):
                arg = i.operands[0]
                if arg.type == cs.CS_OP_IMM:
                    target = arg.imm
                else:
                    assert arg.mem.base == cs.x86.X86_REG_RIP
                    slot = i.address + i.size + arg.mem.disp
                    target = image.relative()[slot]
                    print(f"slot {slot:#x} -> {target:#x}")
                    if slot != 0x64DF848:
                        assert SLOTS[slot] == target
                calls[i.address] = target
            if i.group(cs.CS_GRP_CALL) or i.address in (
                0x582127D, 0x5821281, 0x582178F, 0x5821793, 0x5821798,
                0x58217A6, 0x58217AA, 0x58217B1, 0x5821850, 0x5821890, 0x5821894
            ):
                print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    assert calls == {0x5821760: 0x5821250, 0x582192D: 0x1681E40, 0x58212FA: 0x58225C0,
                     **dict.fromkeys((0x5821312, 0x582132A, 0x58226D9, 0x58226F1), 0x5822700)}
    return bodies


def machine(image, patches=None):
    vm = x.Machine(image, patches)
    vm.memory.statics.update(SLOTS)
    vm.real = frozenset(FDE)
    vm.step_limit = 1000
    return vm


def observe(vm, limit, data):
    if not data:
        raise ValueError("observe requires non-empty data")
    m = vm.memory
    m.reset(1024)
    src = END - len(data)
    m.put_bytes(src, data)
    result = vm.run(ENTRY, {x.RDI: OUT, x.RSI: src, x.RDX: len(data),
                            x.RCX: int(limit is not None), x.R8: limit or 0})
    assert result == OUT and m.bytes_at(src, len(data)) == data
    tag = m.read(OUT, 8)
    if tag == 0:
        return f"ok {m.read(OUT+40, 8)} {m.read(OUT+48, 8)} {m.bytes_at(OUT+8, 32).hex()}"
    assert tag == 1
    error = m.read(OUT+8, 1)
    if error == 0:
        return f"end {m.read(OUT+16, 8)}"
    if error == 2:
        return "limit"
    assert error == 3
    return f"invalid {m.read(OUT+9, 1)} {m.read(OUT+10, 1)}"


def corpus():
    tail = bytes(range(35))
    inputs = {b""}
    for marker in range(256):
        for size in (1, 8, 9, 33):
            inputs.add(bytes([marker]) + tail[:size-1])
    for scalar in (b"\xfa", b"\xfb\x01\0", b"\xfc\x04\x03\x02\x01",
                   b"\xfd" + bytes(range(8)), b"\xfd" + b"\xff"*8):
        for size in range(len(scalar) + len(tail) + 1):
            inputs.add((scalar + tail)[:size])
    return [(limit, data) for data in sorted(inputs) for limit in (None, 7, 8, 39, 40, 41)]


def main():
    blob = x.BINARY.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA
    print("RE-005 #3907 Linux x86-64 #115", SHA, "capstone", cs.__version__, "python", sys.version.split()[0])
    image = x.Image(blob)
    bodies = inspect(image)
    vm = machine(image)
    cases = corpus()
    rows = "".join(f"{'-' if n is None else n} {b.hex()}\n" for n, b in cases)
    rust = subprocess.check_output([ROOT / "work/s24/compare"], input=rows, text=True)
    counts = Counter()
    for case, actual in zip(cases, rust.splitlines(), strict=True):
        expected = observe(vm, *case)
        assert actual == expected, (case, actual, expected)
        counts[actual.split()[0]] += 1
    print(len(cases), "equal", dict(counts), "output sha256", hashlib.sha256(rust.encode()).hexdigest())
    assert len(cases) == 7302 and counts == {"end": 2861, "limit": 3591, "ok": 810, "invalid": 40}
    assert bodies[ENTRY] - vm.seen == {0x5821926, 0x582192D}
    assert vm.seen <= set.union(*bodies.values())
    for start, pcs in bodies.items():
        print(f"{start:#x}..{FDE[start]:#x} {len(vm.seen & pcs)}/{len(pcs)} instructions",
              "unseen", sorted(map(hex, pcs - vm.seen)))
    # Mutate only the interpreter's branch from unsigned > to >= at the second charge.
    assert blob[image.offset(0x5821799)] == 0x87
    mutant = machine(image, {0x5821799: 0x83})
    for data in (b"\x01", b"\x01" + bytes(range(32))):
        good, bad = observe(vm, 40, data), observe(mutant, 40, data)
        print("limit=40", data.hex(), good, "ja->jae", bad)
        assert good != bad and bad == "limit"
    for size in (8, 9):
        data = b"\xff" + bytes(range(size-1))
        result = observe(vm, 8, data)
        print("corrupt", data.hex(), "limit=8", result)
        assert result == ("invalid 3 12" if size == 8 else "invalid 2 12")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    main()
