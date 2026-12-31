"""RE-001 #3914. Static receiver witnesses only. Run from repository root."""
import hashlib
import mmap
from pathlib import Path
import struct

import capstone

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT = 0x1419300
END = TEXT + 0x4fd7700
TARGET = 0x2bb48c0


def require(ok, what):
    if not ok:
        raise ValueError(what)


def frame(m, start, end):
    # Digest-specific .eh_frame_hdr table, data-relative signed entries.
    h = 0xb9ea40
    lo, hi = 0, struct.unpack_from("<I", m, h+8)[0]
    while lo < hi:
        mid = (lo+hi)//2
        key, off = struct.unpack_from("<ii", m, h+12+8*mid)
        if h+key == start:
            break
        if h+key < start:
            lo = mid+1
        else:
            hi = mid
    else:
        raise ValueError(hex(start))
    p = h+off
    length, back, delta, size = struct.unpack_from("<IIiI", m, p)
    cie = p+4-back
    require(cie in (0x103d604, 0xca6ed8) and length >= 12, "CIE")
    require(m[cie+(24 if cie == 0x103d604 else 16)] == 0x1b, "pcrel sdata4")
    require((p+8+delta, size) == (start, end-start), "FDE")
    print(f"FDE {p:#x} CIE {cie:#x} [{start:#x},{end:#x}) {size}", flush=True)


def witnesses(d):
    # These operands distinguish the two sources even when both are pointers.
    for address, expected in {
        0x2762013: "mov r14, qword ptr [rdx + 0x28]",
        0x2762017: "mov rsi, qword ptr [rdx + 0x38]",
        0x27620fa: "mov qword ptr [rsp + 0x30], r14",
        0x2762111: "lea rdx, [rsp + 0x10]",
        0x2762116: "call 0x2bb48c0",
        0x2761ff7: "mov r15, qword ptr [rdx + 0x30]",
        0x27620e6: "mov qword ptr [rsp + 0x40], r15",
        0x2bb48d1: "mov qword ptr [rsp + 0x48], rsi",
        0x2bb490c: "mov rax, qword ptr [rdx + 0x30]",
        0x2bb4910: "mov qword ptr [rsp + 0x18], rax",
        0x2bb4922: "mov r13, qword ptr [rdx + 0x20]",
        0x2bb4a82: "mov r15, r13",
        0x2bb4c93: "call 0x35bf460",
        0x2bb4ca6: "imul rax, qword ptr [rsp + 0x108], 0xb0",
        0x2bb4cc5: "call 0x4556410",
        0x2bb4cd6: "jae 0x2bb4dd0",
        0x2bb4cf3: "imul rcx, rdx, 0xb8",
        0x2bb4cfd: "add rax, 8",
        0x2bb4d5e: "mov qword ptr [rsp + 0x78], r15",
        0x2bb4d98: "mov rsi, qword ptr [rsp + 0x48]",
        0x2bb4da2: "call 0x2bb98a0",
        0x2bb98f3: "mov r13, qword ptr [rdx + 0x10]",
        0x2bb9948: "call 0x35bf460",
        0x2bb9963: "imul r12, qword ptr [rsp + 0x98], 0xb0",
        0x2bb9998: "call 0x4556410",
        0x2bb99c3: "imul rcx, rdx, 0xb8",
    }.items():
        require(d[address] == expected, f"{address:#x} {d[address]}")


def replay(m):
    require(hashlib.sha256(m).hexdigest() == SHA, "wrong node")
    print("RE-001 #3914 node115", SHA, "capstone", capstone.__version__, flush=True)
    inv = Path("research/work-items/RE-001-node115-l1-shared-binary-inventory/undecided.tsv")
    rows = [line for line in inv.read_text().splitlines() if line.startswith("0x2bb48c0\t")]
    require(len(rows) == 1, "baseline")
    print("before", rows[0], flush=True)
    for start, end in [(0x2761fe0, 0x27622e6), (TARGET, 0x2bb5293),
                       (0x2bb98a0, 0x2bba0f5), (0x35bf460, 0x35bf4f2),
                       (0x4556410, 0x4556544)]:
        frame(m, start, end)
    hits = []
    for opcode in (b"\xe8", b"\xe9"):
        i = TEXT-4096
        while (i := m.find(opcode, i, END-4096-4)) >= 0:
            if i+4096+5+struct.unpack_from("<i", m, i+1)[0] == TARGET:
                hits.append(i+4096)
            i += 1
    require(hits == [0x2762116], "direct references")
    print("text E8/E9 candidate", hex(hits[0]), flush=True)
    rel = [(v,t,a) for v,t,a in struct.iter_unpack("<QQq", m[0x6be8:0x16a8b0])
           if v == 0x64e6498 or (t == 8 and a == TARGET)]
    require(rel == [(0x64e6498, 8, 0x369a210)], "user fallback")
    print("RELATIVE 0x64e6498 -> 0x369a210, no RELATIVE to target", flush=True)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    d = {}
    for start, end in [(0x2761fe0, 0x276211b), (TARGET, 0x2bb4b69),
                       (0x2bb4c56, 0x2bb4da7), (0x2bb4dd0, 0x2bb4e1d),
                       (0x2bb98a0, 0x2bb99d2), (0x35bf460, 0x35bf4f2),
                       (0x4556410, 0x4556544)]:
        cursor = start
        for ins in md.disasm(m[start-4096:end-4096], start):
            d[cursor] = (ins.mnemonic+" "+ins.op_str).strip()
            print(f"{cursor:x} {ins.bytes.hex()} {d[cursor]}", flush=True)
            cursor += ins.size
        require(cursor == end, "decode gap")
    witnesses(d)
    for at, old, new in [(0x2762013, "0x28", "0x38"), (0x2bb4ca6, "0xb0", "0xb8"),
                         (0x2bb4cd6, "jae", "ja"), (0x2bb4d5e, "r15", "r13")]:
        try:
            witnesses({**d, at: d[at].replace(old, new)})
        except ValueError as err:
            print("rejected", err, flush=True)
        else:
            raise ValueError("control accepted")
    print("after: RSI user, capture+32 collection, capture+48 key, tree 176 / ring 184+offset 8", flush=True)


with open("artifacts/node/115/hl-node", "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as node:
    replay(node)
