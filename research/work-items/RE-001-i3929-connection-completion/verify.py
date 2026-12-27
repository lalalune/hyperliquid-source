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


EXPECTED_OFFLINE_LOG_EXACT = ['0x2acd6e7 488d8ba8100000', '0x2acd6ee 48894c2428', '0x2ace633 488d83802f0000', '0x2ace63a 4889442440', '0x2ace581 488d8380010000', '0x2ace588 4889442478', '0x2acff23 80bb792f000000740d488dbc24d8410000e8b75afdffc683792f000000c6837a2f000002488b7c2428e8afbefdff488b442440c60002488b7c2478e8adc8fdff', '0x2aabe00 530fb687d21e000085c0741683f803751e', '0x2aabe2f 5bc3', '0x2aac810 530fb687002e000085c0742483f803751d', '0x2aac83e 5bc3', '0x2acd0a7 4c8dab28110000', '0x2acd103 4c896c2428', '0x2acd079 488d83e02f0000', '0x2acd080 4889442448', '0x2acd012 488d8310020000', '0x2acd019 4889842480000000', '0x2ad002a 80bbd92f000000740d488dbc2448230000e8001cfdffc683d92f000000c683da2f000002488b7c2428e848c2fdff488b442448c60002488bbc2480000000e8a3cdfdff', '0x2aac2a0 530fb687b21e000085c0741d83f803751e', '0x2aac2cf 5bc3', '0x2aace10 530fb687d02d000085c0742483f803751d', '0x2aace3e 5bc3', '0x2ad12cd 488d8ba8100000', '0x2ad12d4 48894c2418', '0x2ad2651 488d83802f0000', '0x2ad2658 4889442440', '0x2ad259f 488d8380010000', '0x2ad25a6 4889442448', '0x2ad3f4b 80bb792f000000740d488dbc24b8410000e8ef37fdffc683792f000000c6837a2f000002488b7c2418e85788fdff488b442440c60002488b7c2448e8f58efdff', '0x2aac7d0 530fb687d21e000085c0741683f803751e', '0x2aac7ff 5bc3', '0x2aace80 530fb687002e000085c0742483f803751d', '0x2aaceae 5bc3', '0x2ad0f74 4c8da328110000', '0x2ad0fd0 4c89642438', '0x2ad0f46 488d83e02f0000', '0x2ad0f4d 4889442440', '0x2ad0edf 488d8310020000', '0x2ad0ee6 48898424a0000000', '0x2ad4052 80bbd92f000000740d488dbc24a0320000e8d8dbfcffc683d92f000000c683da2f000002488b7c2438e82082fdff488b442440c60002488bbc24a0000000e87b8dfdff', '0x2aac2a0 530fb687b21e000085c0741d83f803751e', '0x2aac2cf 5bc3', '0x2aace10 530fb687d02d000085c0742483f803751d', '0x2aace3e 5bc3', 'rejected mutations 564']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def verify(owner, site, temp, work, inner, middle, i, o, m):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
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
    print("rejected mutations", sum(verify(*case) for case in CASES))
