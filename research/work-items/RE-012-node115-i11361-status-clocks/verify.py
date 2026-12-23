# SPDX-License-Identifier: MIT
"""Static #115 compact clone, expansion and reader. Compare the source handler offline."""
import bisect
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import parse_cie

if not __debug__:
    sys.exit("assertions required")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OLD = Path("research/work-items/RE-012-node115-i11361-pair-a")
PROBE = Path("work/i11361-status-clocks/probe")
sha = lambda b: hashlib.sha256(b).hexdigest()
elf = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(elf) == TARGET
print("Linux x86-64 #115", TARGET, "ELF VAs, exclusive FDE end")
sec = {s["name"]: s for s in sections(elf)}
H = sec[".eh_frame_hdr"]["address"]
F = sec[".eh_frame"]
T = sec[".text"]
assert H == sec[".eh_frame_hdr"]["offset"] and F["address"] == F["offset"]
assert elf[H:H+4] == bytes.fromhex("011b033b")
u32 = lambda p: struct.unpack_from("<I", elf, p)[0]
i32 = lambda p: struct.unpack_from("<i", elf, p)[0]
rela = sec[".rela.dyn"]
slots = {0x64df480, 0x64e80e8, 0x64df508}
found = {}
for at in range(rela["offset"], rela["offset"] + rela["size"], 24):
    slot, info, addend = struct.unpack_from("<QQq", elf, at)
    if slot in slots:
        found[slot] = info, addend
        print(f"rela.dyn {slot:#x} info={info:#x} addend={addend:#x}")
assert found == {0x64df480: (8, 0x6355830), 0x64e80e8: (8, 0x38c6590),
                 0x64df508: (7 << 32 | 6, 0)}
name = sec[".dynstr"]["offset"] + u32(sec[".dynsym"]["offset"] + 7*24)
assert elf[name:name+7] == b"memcpy\0"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
code = {}


def trace(entry, spans):
    idx = bisect.bisect_left(range(u32(H+8)), entry, key=lambda n: H+i32(H+12+8*n))
    row = H+12+8*idx
    assert H+i32(row) == entry
    fde = H+i32(row+4)
    cie = fde+4-u32(fde+4)
    assert F["offset"] <= cie < fde < F["offset"] + F["size"]
    assert parse_cie(elf, cie, cie+8, cie+4+u32(cie), 0, 0)["fde_encoding"] == 0x1b
    assert entry == fde+8+i32(fde+8)
    end = entry+i32(fde+12)
    assert T["address"] <= entry < end <= T["address"]+T["size"]
    off = entry - T["address"] + T["offset"]
    body = elf[off:off+end-entry]
    print(f"FDE {fde:#x} CIE {cie:#x} {entry:#x}..{end:#x}", sha(body))
    ranges = [tuple(int(x, 16) for x in r.split("-")) for r in spans.split()]
    for va, size, op, args in md.disasm_lite(body, entry):
        if any(r[0] <= va <= r[-1] for r in ranges):
            raw = body[va-entry:va-entry+size]
            code[va] = next(md.disasm(raw, va))
            print(f"{va:08x} {raw.hex():<22} {op} {args}".rstrip())
    assert all(v in code and entry <= v < end for r in ranges for v in r)


trace(0x55ea030, "55ea09e-55ea0a1 55ea0f8 55ea29f 55eb817 55ebc19-55ebc28 "
      "55ecddf-55ecdf6 55eeac1 55eeb0f 55f1946 55f1f57-55f1f6c 55f1fd8-55f1fef")
trace(0x548ce30, "548ce9e 548cecb 548d495-548d4aa 548d6a8-548d71a 548d82f-548d868")
trace(0x5a6bfb0, "5a6c020 5a6c045-5a6c0b2 5a6c0e0-5a6c188 5a6c1bc-5a6c1d4 "
      "5a6c1fc-5a6c31e 5a6c364")
trace(0x38c6590, "38c659e-38c65c7 38c665f-38c6699")
trace(0x5a08720, "5a08731-5a087a6 5a08db1-5a08dc2")
trace(0x567bd50, "567bd6d-567bd89 567c0c7-567c0e2")
trace(0x567bc40, "567bc4e-567bc64 567bc82-567bc90 567bcdb-567bd00")
trace(0x567bb70, "567bb7e-567bbd7")
trace(0x2a42a60, "2a42a79 2a42a99 2a42b56-2a42b62 2a42c71-2a42c80")
trace(0x2b7c760, "2b7c783-2b7c7be 2b7c8a1-2b7c8a9")


def validate(c):
    d = lambda a: c[a].disp
    k = lambda a: c[a].operands[-1].imm
    rip = lambda a: a + c[a].size + d(a)
    for site in (0x55f1fe8, 0x548cecb, 0x548d852, 0x5a6c07c, 0x5a6c13a, 0x5a6c1d4,
                 0x5a6c313, 0x38c65c1, 0x38c666f, 0x567bd89, 0x567c0d6, 0x567bce0, 0x567bbb7):
        assert rip(site) == 0x64df508
    assert rip(0x5a6c062) == rip(0x548d834) == rip(0x5a6c2f1) == 0x64df480
    assert rip(0x5a6c104) == 0x64e80e8
    for at, dest in [(0x5a6c058, 0x55ea030), (0x5a6c0aa, 0x548ce30), (0x5a6c16a, 0x5a08720),
                     (0x5a6c21c, 0x567bd50), (0x5a6c25d, 0x567bc40), (0x5a6c29e, 0x567bb70),
                     (0x2a42b62, 0x2b7c760), (0x2a42c80, 0x2b7c760)]:
        assert c[at].mnemonic == "call" and k(at) == dest
    assert d(0x55ea0f8) == d(0x55eeac1) == d(0x55eeb0f)
    assert d(0x55ea29f) == d(0x55eb817) == d(0x55f1946)
    assert d(0x55ebc1d) == d(0x55ecdef) == d(0x55ebc28)+8 == d(0x55ecddf)+8
    assert k(0x55f1fe0) == 0xba0 and k(0x5a6c05d) == k(0x5a6c083) == 0x42c8
    assert k(0x548d715) == 0x1700 and k(0x548d82f) == k(0x548d847) == 0x4e38
    assert d(0x548d708) == d(0x548d83f)
    now = d(0x55ebc24)
    assert now == d(0x55ebc19)-8 == d(0x55ecde7)-d(0x55f1fd8) == d(0x55ecdf6)-d(0x55f1fd8)-8
    assert now == d(0x548d6dd) == d(0x548d6e1)-d(0x548d710) == d(0x2b7c783)-8 == d(0x2b7c78a) == 0x60
    compact = d(0x55f1f65)
    assert compact == d(0x55f1f6c) == d(0x55f1f57)-8 == d(0x55f1f5e)-8
    assert compact == d(0x548d495) == d(0x548d4a4)-8 == 0x4294
    wide = d(0x548d49c) - d(0x548d83f)
    assert wide == d(0x548d4aa)-d(0x548d83f)-8 == d(0x2b7c792) == d(0x2b7c7a5)-4 == d(0x2b7c7b8)-8 == 0x4e04
    assert k(0x5a6c0e0) == k(0x38c65a1) == k(0x38c65aa) == k(0x5a087a2) == 2
    assert k(0x38c65bc) == k(0x38c6667) == 0x420 and k(0x5a087a6) == 0x5a0878e
    box = d(0x5a6c10a) - d(0x5a6c122)
    assert box == k(0x5a6c132) == d(0x5a08737) == 0x450
    assert k(0x5a6c1cc) == k(0x567bd84) == k(0x567c0dd)-8 == 0x470
    assert d(0x567c0c7) == d(0x2a42a99) == 0x6a8 and d(0x567bd70) == d(0x567c0ce)
    slot = d(0x567c0c7) + d(0x567bd7c) - d(0x567c0ce) + box
    assert slot == d(0x2a42b56) == d(0x2a42c71) == 0xb00
    assert d(0x567bc82)+k(0x567bce7) == 0x130 < d(0x567c0c7)
    assert d(0x567bb84)+k(0x567bbbe) == 0x400 < d(0x567c0c7)
    assert k(0x567bcf2) == k(0x567bbc9) == k(0x5a6c2de) == k(0x5a6c30b)-16 == 0xb28
    assert [c[x].mnemonic for x in (0x2b7c798, 0x2b7c7ab, 0x2b7c7be)] == ["setl", "setb", "jb"]
    return now, compact, wide


now, compact, wide = validate(code)
print(f"PASS 10 FDEs {len(code)} selected instructions time={now:#x} deadline={compact:#x}->{wide:#x}")
for va in (0x55ebc19, 0x55f1f57, 0x548d4aa, 0x548d6dd, 0x567bd7c, 0x2a42c71):
    original = code[va]
    raw = bytearray(original.bytes)
    raw[original.disp_offset] ^= 1
    changed = next(md.disasm(bytes(raw), va))
    try:
        validate({**code, va: changed})
    except AssertionError:
        print(f"rejected {va:#x} displacement {original.disp:#x}->{changed.disp:#x}")
    else:
        raise AssertionError(hex(va))

# Preserve the earlier null-only comparison, including its eight disagreements.
frozen = (OLD / "replies.jsonl").read_bytes()
assert sha(frozen) == "24b23b5e5a44f5a9ff600d6af05a0845da74bf4dac293537add2f401acd02ff4"
rows = [json.loads(line) for line in frozen.splitlines()]
cases = [r for r in rows if "case" in r]
assert len(cases) == 15 and sum(r["integrated_expression"] != r["target_model"] for r in cases) == 8


def jan1(year):
    from datetime import date
    flags = (date(year, 1, 1).weekday()+5) % 7 + 1 | 8
    return struct.pack("<iII", year << 13 | 16 | flags, 0, 0)


def compare(row, state, target):
    assert sha(state) == row["compact_sha256"]
    # Only carry the tested fields and valid wrong-lane controls into a synthetic live view.
    live = bytearray(0x4e38)
    live[:0xba0] = state[:0xba0]
    live[wide-12:wide+24] = state[compact-12:compact+24]
    if len(state) != 0x42c8:
        live.pop()
    for layout, fixture in (("compact", state), ("expanded", live)):
        got = subprocess.check_output([PROBE], input=fixture).decode().removesuffix("\n")
        name = row.get("case", row.get("control"))
        assert got == target, (name, layout, got, target)
        print(layout, name, sha(fixture), got)


for row in cases:
    image = bytearray(0x42c8)
    struct.pack_into("<Q", image, 0x28, 41)
    image[now:now+24] = bytes.fromhex(row["current"]) + jan1(1999)
    image[compact-12:compact+24] = jan1(1900) + bytes.fromhex(row["deadline"]) + jan1(2200)
    compare(row, image, row["target_model"])
    if row["case"] == "one_ns_left":
        control = image

for row in rows[len(cases):]:
    bad = control.copy()
    label = row["control"]
    if label == "short":
        bad.pop()
    elif label == "bad_flags":
        bad[now] ^= 1
    elif label == "missing_deadline":
        bad[compact:compact+12] = bytes(12)
    elif label == "bad_seconds":
        struct.pack_into("<I", bad, compact+4, 86_400)
    elif label == "bad_nanos":
        struct.pack_into("<I", bad, now+8, 1_000_000_000)
    elif label == "stale_height":
        struct.pack_into("<Q", bad, 0x28, 42)
    else:
        dst, src = (int(s, 16) for s in label.split(" from "))
        bad[dst:dst+12] = control[src:src+12]
    compare(row, bad, row.get("projection", row.get("source")))
assert len(rows) == 24
print("PASS 2 layouts x (15 HTTP 200 byte matches, 6 refusals, 3 wrong-lane replies).")
print("Original hl-node expression still disagrees on 8/15. No live publication tested.")
