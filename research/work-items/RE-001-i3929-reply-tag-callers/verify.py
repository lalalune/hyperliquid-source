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
    print(hex(start), raw.hex(), flush=True)
    for pos in range(size):
        changed = bytearray(raw)
        changed[pos] ^= 1
        try:
            verify_block(start, changed, expected)
        except ValueError:
            continue
        raise ValueError(("undetected mutation", hex(start + pos)))
    return size


def forwarding(site, scratch):
    """Status 17 stages bytes 3..111 before testing the second sentinel."""
    ops = [("movzx", "r13d, byte ptr [rsp + 0xf2]")]
    for n in range(0, 96, 16):
        ops.extend([
            ("movups", f"xmm0, xmmword ptr [rsp + {0xf3 + n:#x}]"),
            ("movaps", f"xmmword ptr [rsp + {scratch + n:#x}], xmm0"),
        ])
    ops.extend([
        ("movupd", "xmm0, xmmword ptr [rsp + 0x150]"),
        ("movupd", f"xmmword ptr [rsp + {scratch + 93:#x}], xmm0"),
        ("cmp", "ecx, 0x1a4"),
        ("je", hex(site + 44)),
    ])
    for n in (93, 80, 64):
        ops.extend([
            ("movups" if n == 93 else "movaps", f"xmm0, xmmword ptr [rsp + {scratch + n:#x}]"),
            ("movups", f"xmmword ptr [r15 + {n + 3:#x}], xmm0"),
        ])
    for i in range(4):
        ops.append(("movapd", f"xmm{i}, xmmword ptr [rsp + {scratch + i * 16:#x}]"))
    for i in reversed(range(4)):
        offset = hex(i * 16 + 3) if i else "3"
        ops.append(("movupd", f"xmmword ptr [r15 + {offset}], xmm{i}"))
    return ops + [
        ("mov", "word ptr [r15], ax"),
        ("mov", "byte ptr [r15 + 2], r13b"),
        ("jmp", hex(site + 54)),
    ]


def verify(parent, site, producer, drop, payload, other):
    check(all(x in ends for x in (producer, payload, other)), "callee FDE")
    check(ends[drop] == drop + 32, "outlined extent")
    print("caller", hex(parent), "drop", hex(drop), flush=True)
    count = inspect(parent, site - 273, 29, [
        ("call", hex(producer)),
        ("mov", "r13d, eax"),
        ("movzx", "eax, word ptr [rsp + 0xf0]"),
        ("movzx", "ecx, ax"),
        ("cmp", "r13b, 0x11"),
        ("jne", hex(site)),
    ])
    scratch = 0x300 if parent == 0x2c31c70 else 0x1f0
    count += inspect(parent, site - 244, 244, forwarding(site, scratch))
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
    print("rejected mutations", total, flush=True)
