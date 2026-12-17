"""Class transfer wrappers up to the DEX 0 handoff, using decoded amounts."""
from collections import Counter
from itertools import product
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import risk_position_update115 as cpu
from risk_position_update115 import RAX, RCX, RDI, RDX, RSI, R8, R9

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EX, PAY, KEY, OUT, ROW, CLASS, TEXT = (cpu.HEAP_BASE + n * 0x1000 for n in (0, 5, 6, 7, 8, 9, 10))
USER, CHILD, OTHER = (bytes([n]) * 20 for n in (0x11, 0xab, 0x22))
LIMIT = 0xccccccccccccccc


def require(value, msg):
    if not value:
        raise ValueError(msg)


class Handoff(Exception):
    pass


def one(m, kind, category, flags):
    # 0 plain, 1..4 child with valid/absent/wrong key/wrong owner,
    # 5 explicit self, 6..8 system amount 0/cutoff-1/cutoff.
    system = kind >= 6
    child = USER if kind == 5 else CHILD
    direction = flags >> 3
    amount = (0, LIMIT-1, LIMIT)[kind-6] if system else 2_500_000
    mem = m.memory
    mem.reset(0x10000)
    mem.put_bytes(EX, bytes(0xb000))

    def pack(addr, fmt, *args):
        mem.put_bytes(addr, struct.pack("<"+fmt, *args))

    def amount_parser(machine):
        r = machine.regs
        require(r[RSI] == TEXT and r[RDX] == len(text), "text header")
        pack(r[RDI], "H6xQB20s", 0x1a2, amount, int(kind != 0), child)

    def category_lookup(machine):
        r = machine.regs
        require(r[RDI] == EX, "exchange")
        require(mem.bytes_at(r[RSI], 20) == (CHILD if kind == 1 else USER), "lookup key")
        r[RAX] = CLASS

    def balance(machine):
        r = machine.regs
        require(r[RSI] == EX and r[RDX] == 0, "DEX 0")
        raise Handoff(mem.bytes_at(r[RCX], 20).hex(), r[R9], r[R8])

    m.real = {0x2c00d20, 0x2c037a0}
    m.calls = {0x2a8a770: category_lookup, 0x2a82ea0: balance}
    m.slots = {0x44c83f0: amount_parser}
    mem.statics[0x64e50c0] = 0x44c83f0
    mem.put_bytes(KEY, USER)
    pack(EX+0x7b8, "BB", flags & 1, (flags >> 1) & 1)
    pack(EX+0x42ac, "B", (flags >> 2) & 1)
    pack(CLASS+0x3c, "B", category)
    if kind in (1, 3, 4):
        pack(EX+0x3ca8, "QQ", ROW, 1)
        pack(ROW+8, "20s20s", OTHER if kind == 3 else CHILD, OTHER if kind == 4 else USER)
    if system:
        pack(PAY, "QB", amount, direction)
    else:
        text = b"2.5" + (b" subaccount:" + child.hex().encode() if kind else b"")
        mem.put_bytes(TEXT, text)
        pack(PAY, "QQQ", len(text), TEXT, len(text))
        pack(PAY+0x40, "B", direction)
    try:
        m.run(0x239d920 if system else 0x23989e0, {RDI: OUT, RSI: PAY, RDX: KEY, RCX: EX})
    except Handoff as edge:
        return (0, *edge.args)
    require(mem.read(OUT, 1) == 15, "expected rejection")
    code = mem.read(OUT+16, 2)
    if code == 0xeb:
        require(mem.bytes_at(OUT+18, 40) == USER + child, "wrong owner error")
    if code == 0x154:
        require(mem.read(OUT+24, 8) == amount, "wrong overflow word")
    return (code, "-", 0, 0)


def main():
    image = cpu.load_image(expected=SHA)
    require(image.relative()[0x64e50c0] == 0x44c83f0, "parser slot")
    for entry in (0x23989e0, 0x239d920, 0x2c00d20, 0x2c037a0, 0x2a82ea0):
        image.exact_fde(entry)
    m = cpu.Machine(image)
    rows = [(*case, *one(m, *case)) for case in product(range(9), (0, 1, 2, 3, 4, 5, 255), range(16))]
    content = "".join("\t".join(map(str, row))+"\n" for row in rows)
    path = HERE / "transfers.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(content)
    require(path.read_text() == content, "fixture drift")
    print(SHA, len(rows), "cases,", m.steps, "interpreted instructions")
    print(sorted(Counter(row[3] for row in rows).items()))
    for address, case in [(0x2c037d5, (0, 0, 0)), (0x239d969, (7, 4, 1)),
                          (0x239d935, (8, 0, 0)), (0x2c00e48, (2, 0, 0))]:
        mutant = cpu.Machine(image, patches={address: image.blob[image.offset(address)] ^ 1})
        require(one(mutant, *case) != one(m, *case), hex(address))
        print("detected changed operand", hex(address))


if __name__ == "__main__":
    main()
