"""Bind inline cleanup and result stores to the corresponding outlined drops."""
import csv
import hashlib
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
from elf_index import sections


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


elf = Path("artifacts/node/115/hl-node").read_bytes()
fde = Path("work/index/node-115-fde.tsv").read_bytes()
check(sha(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
check(sha(fde) == "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447", "index")
ends = {int(r["start_va"], 16): int(r["end_va"], 16)
        for r in csv.DictReader(fde.decode().splitlines(), delimiter="\t") if r["section"] == ".text"}
sec = {s["name"]: s for s in sections(elf)}
shift = sec[".text"]["offset"] - sec[".text"]["address"]
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

# Caller, inline comparison, status producer, outlined drop, payload, other.
CASES = (
    (0x2c31c70, 0x2c3255a, 0x2a8a000, 0x2c92f40, 0x2c89630, 0x2c94f00),
    (0x5573d40, 0x55745d6, 0x55a2050, 0x562da70, 0x5625690, 0x5630000),
    (0x55746e0, 0x5574f76, 0x55a1de0, 0x562da70, 0x5625690, 0x5630000),
)


def verify_block(start, raw, expected):
    decoded = list(decoder.disasm(raw, start))
    actual = [(i.mnemonic, i.op_str) for i in decoded]
    check(actual == expected, (hex(start), actual))
    check(sum(i.size for i in decoded) == len(raw), "trailing bytes")


def inspect(owner, start, size, expected):
    check(owner <= start and start + size <= ends[owner], "outside FDE")
    body = elf[shift + owner:shift + ends[owner]]
    boundaries = {i.address for i in decoder.disasm(body, owner)}
    check(start in boundaries and (start + size in boundaries or start + size == ends[owner]),
          "instruction boundaries")
    raw = elf[shift + start:shift + start + size]
    verify_block(start, raw, expected)
    print(hex(start), raw.hex())
    for pos in range(size):
        changed = bytearray(raw)
        changed[pos] ^= 1
        try:
            verify_block(start, changed, expected)
        except ValueError:
            continue
        raise ValueError(("undetected mutation", hex(start + pos)))
    return size


def verify(parent, site, producer, drop, payload, other):
    check(all(x in ends for x in (producer, payload, other)), "callee FDE")
    check(ends[drop] == drop + 32, "outlined extent")
    print("caller", hex(parent), "drop", hex(drop))
    count = inspect(parent, site - 273, 29, [
        ("call", hex(producer)),
        ("mov", "r13d, eax"),
        ("movzx", "eax, word ptr [rsp + 0xf0]"),
        ("movzx", "ecx, ax"),
        ("cmp", "r13b, 0x11"),
        ("jne", hex(site)),
    ])
    count += inspect(parent, site, 57, [
        ("cmp", "ecx, 0x1a3"),
        ("je", hex(site + 44)),
        ("cmp", "ecx, 0x1a2"),
        ("jne", hex(site + 31)),
        ("lea", "rdi, [rsp + 0xf8]"),
        ("call", hex(payload)),
        ("jmp", hex(site + 44)),
        ("lea", "rdi, [rsp + 0xf0]"),
        ("call", hex(other)),
        ("mov", "byte ptr [r15 + 2], r13b"),
        ("mov", "word ptr [r15], 0x1a3"),
        ("mov", "rax, r15"),
    ])
    count += inspect(parent, site + 151, 13, [
        ("lea", "rdi, [rsp + 0xf0]"),
        ("call", hex(drop)),
    ])
    count += inspect(drop, drop, 32, [
        ("movzx", "eax, word ptr [rdi]"),
        ("cmp", "eax, 0x1a3"),
        ("je", hex(drop + 26)),
        ("cmp", "eax, 0x1a2"),
        ("jne", hex(drop + 27)),
        ("add", "rdi, 8"),
        ("jmp", hex(payload)),
        ("ret", ""),
        ("jmp", hex(other)),
    ])
    return count


if __name__ == "__main__":
    total = sum(verify(*row) for row in CASES)
    print("rejected mutations", total)
