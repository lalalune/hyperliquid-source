"""Check guarded completion and both nested discriminants in two node #115 polls."""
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


# Poll, guard site, temporary, guarded call, inner and intermediate dispatchers,
# then (frame address instruction, stack slot) for inner, outer and intermediate.
CASES = (
    (0x2accee0, 0x2acff23, 0x41d8, 0x2aa59f0, 0x2aabe00, 0x2aac810,
     (0x2acd6e7, 0x28), (0x2ace633, 0x40), (0x2ace581, 0x78)),
    (0x2accee0, 0x2ad002a, 0x2348, 0x2aa1c40, 0x2aac2a0, 0x2aace10,
     (0x2acd0a7, 0x28), (0x2acd079, 0x48), (0x2acd012, 0x80)),
    (0x2ad0db0, 0x2ad3f4b, 0x41b8, 0x2aa7750, 0x2aac7d0, 0x2aace80,
     (0x2ad12cd, 0x18), (0x2ad2651, 0x40), (0x2ad259f, 0x48)),
    (0x2ad0db0, 0x2ad4052, 0x32a0, 0x2aa1c40, 0x2aac2a0, 0x2aace10,
     (0x2ad0f74, 0x38), (0x2ad0f46, 0x40), (0x2ad0edf, 0xa0)),
)


def dispatch(fn, offset, zero, done):
    count = inspect(fn, fn, 17, [
        ("push", "rbx"), ("movzx", f"eax, byte ptr [rdi + {offset:#x}]"),
        ("test", "eax, eax"), ("je", hex(fn + zero)),
        ("cmp", "eax, 3"), ("jne", hex(fn + done)),
    ])
    return count + inspect(fn, fn + done, 2, [("pop", "rbx"), ("ret", "")])


def anchor(owner, pair, reg, offset, gap=7):
    start, slot = pair
    n = inspect(owner, start, 7, [("lea", f"{reg}, [rbx + {offset:#x}]")])
    return n + inspect(owner, start + gap, 5 if slot < 128 else 8,
                       [("mov", f"qword ptr [rsp + {slot:#x}], {reg}")])


def verify(owner, site, temp, work, inner, middle, i, o, m):
    shared = inner == 0x2aac2a0
    guard = 0x2fd9 if shared else 0x2f79
    tag = 0x1eb2 if shared else 0x1ed2
    outer = 0x2dd0 if shared else 0x2e00
    reg = "r13" if owner == 0x2accee0 else "r12"
    count = anchor(owner, i, reg if shared else "rcx", guard + 1 - tag,
                   0x5c if shared else 7)
    count += anchor(owner, o, "rax", guard + 7)
    count += anchor(owner, m, "rax", guard + 7 - outer)
    count += inspect(owner, site, 67 if shared else 64, [
        ("cmp", f"byte ptr [rbx + {guard:#x}], 0"), ("je", hex(site + 22)),
        ("lea", f"rdi, [rsp + {temp:#x}]"), ("call", hex(work)),
        ("mov", f"byte ptr [rbx + {guard:#x}], 0"),
        ("mov", f"byte ptr [rbx + {guard + 1:#x}], 2"),
        ("mov", f"rdi, qword ptr [rsp + {i[1]:#x}]"), ("call", hex(inner)),
        ("mov", f"rax, qword ptr [rsp + {o[1]:#x}]"), ("mov", "byte ptr [rax], 2"),
        ("mov", f"rdi, qword ptr [rsp + {m[1]:#x}]"), ("call", hex(middle)),
    ])
    return (count + dispatch(inner, tag, 41 if shared else 34, 47)
            + dispatch(middle, outer, 48, 46))


if __name__ == "__main__":
    print("rejected mutations", sum(verify(*case) for case in CASES), flush=True)
