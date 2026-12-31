"""Read-only node #115 FDE, call-site table and cold cleanup checks."""
import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path.cwd() / "tools"))
from fde_extents import eh_frame_records, sections, uleb

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def check(value, subject):
    if not value:
        raise ValueError(subject)


def call_sites(raw, base):
    # Omitted LPStart and type table, ULEB128 call-site fields.
    check(raw[:3] == b"\xff\xff\x01", "unexpected LSDA header")
    size, pos = uleb(raw, 3, len(raw))
    check(pos + size == len(raw), "call-site table extent")
    entries = []
    while pos < len(raw):
        start, pos = uleb(raw, pos, len(raw))
        length, pos = uleb(raw, pos, len(raw))
        landing, pos = uleb(raw, pos, len(raw))
        action, pos = uleb(raw, pos, len(raw))
        check(action == 0, "non-cleanup action")
        entries.append((base + start, base + start + length, base + landing if landing else None))
    return entries


def replay():
    image = Path("artifacts/node/115/hl-node").read_bytes()
    check(hashlib.sha256(image).hexdigest() == NODE, "node digest")
    print("Linux x86-64 #115 SHA256", NODE, flush=True)
    secs = sections(image)
    by_name = {s["name"]: s for s in secs}
    cies, frames = eh_frame_records(image, secs)

    def part(name):
        sec = by_name[name]
        return image[sec["offset"]:sec["offset"] + sec["size"]]

    def read(va, size, name=".text"):
        sec = by_name[name]
        offset = va - sec["address"]
        check(0 <= offset <= sec["size"] - size, hex(va))
        pos = sec["offset"] + offset
        return image[pos:pos + size]

    def branch(pc, dest, op=0xe8):
        raw = read(pc, 5)
        check(raw[0] == op and pc + 5 + struct.unpack_from("<i", raw, 1)[0] == dest, hex(pc))

    syms, strings = part(".dynsym"), part(".dynstr")
    slots = {}
    for section in (".rela.dyn", ".rela.plt"):
        for slot, info, addend in struct.iter_unpack("<QQq", part(section)):
            if info >> 32 and not addend:
                name, = struct.unpack_from("<I", syms, 24 * (info >> 32))
                slots[slot] = (info & 0xffffffff, strings[name:strings.index(0, name)])
    check(slots[0x64fee68] == (1, b"__gxx_personality_v0"), "C++ personality")
    for va, symbol in [(0x63f0dc0, b"_ZdaPv"), (0x63f0d80, b"_ZdlPvm"),
                       (0x63f0a50, b"_Unwind_Resume"), (0x63f0e30, b"_Znam")]:
        jmp = read(va, 6, ".plt")
        off, = struct.unpack_from("<i", jmp, 2)
        check(jmp[:2] == b"\xff\x25" and slots[va + 6 + off] == (7, symbol), symbol)

    def region(start, end, lsda, size, expected):
        fde, = [f for f in frames if f["start"] == start]
        check(fde["end"] == end and fde["lsda"] == lsda, hex(start))
        digest = hashlib.sha256(read(start, end - start)).hexdigest()
        print(f"FDE {fde['fde']:#x} [{start:#x},{end:#x}) SHA256 {digest}", flush=True)
        if lsda is None:
            return
        check(cies[fde["cie"]]["personality_slot"] == 0x64fee68, "personality")
        data = read(lsda, size, ".gcc_except_table")
        check(call_sites(data, start) == expected, hex(lsda))
        print(f"LSDA {lsda:#x} {data.hex()}", flush=True)
        for a, b, pad in expected:
            print(f"  [{a:#x},{b:#x}) landing {hex(pad) if pad else 'none'} action 0", flush=True)
        return data

    record = region(0x5d4e420, 0x5d4e59c, 0x40821a, 19, [
        (0x5d4e44e, 0x5d4e453, None),
        (0x5d4e47c, 0x5d4e481, 0x5d4e590),
        (0x5d4e563, 0x5d4e568, 0x5d4e590),
    ])
    region(0x5d4e3ea, 0x5d4e41d, 0x40822d, 8, [(0x5d4e413, 0x5d4e418, None)])
    region(0x61b3720, 0x61b375f, None, 0, [])
    region(0x61b35c0, 0x61b371d, 0x429414, 11, [(0x61b3670, 0x61b3707, 0x61b3711)])
    region(0x61b3596, 0x61b35bb, 0x42941f, 8, [(0x61b35b1, 0x61b35b6, None)])
    region(0x61cf670, 0x61cf767, 0x42a4c2, 9, [(0x61cf6c5, 0x61cf6ca, 0x61cf75b)])
    region(0x61cf650, 0x61cf666, 0x42a4cb, 8, [(0x61cf661, 0x61cf666, None)])

    for pc, dest in [(0x5d4e44e, 0x606ca40), (0x5d4e47c, 0x61b3720),
                     (0x5d4e4ba, 0x63f0dc0), (0x5d4e4c9, 0x63f0dc0),
                     (0x5d4e4e8, 0x61b18d0), (0x5d4e4f5, 0x63f0d80),
                     (0x5d4e4fd, 0x60d52f0), (0x5d4e563, 0x61cf670),
                     (0x5d4e3f3, 0x63f0dc0), (0x5d4e3fb, 0x60d52f0),
                     (0x5d4e413, 0x63f0a50), (0x61b373c, 0x61b35c0),
                     (0x61b35b1, 0x63f0a50), (0x61cf6c5, 0x63f0e30),
                     (0x61cf661, 0x63f0a50)]:
        branch(pc, dest)
    for pc, dest in [(0x5d4e597, 0x5d4e3ea), (0x61b3718, 0x61b3596), (0x61cf762, 0x61cf650)]:
        branch(pc, dest, 0xe9)
    for pc, encoding in [
        (0x5d4e45f, "488bb55006000048c7430800000000"),
        (0x5d4e485, "488b7b08"), (0x5d4e4b1, "488943084885ff7414"),
        (0x5d4e4bf, "488b7c24284885ff7405"),
        (0x5d4e4ce, "4c8bad5006000048c78550060000000000004d85ed74154c89ef"),
        (0x5d4e4ed, "be380000004c89ef"), (0x5d4e4fa, "4c89e7"),
        (0x5d4e590, "f30f1efa4889c5"), (0x5d4e3ea, "488b7b084885ff7405"),
        (0x5d4e3f8, "4c89e7"), (0x5d4e410, "4889ef"),
    ]:
        check(read(pc, len(encoding) // 2) == bytes.fromhex(encoding), hex(pc))

    # Detect a one-byte landing shift and reject a forged nonzero action.
    check(call_sites(record[:10] + b"\xf1" + record[11:], 0x5d4e420)[1][2] == 0x5d4e591,
          "landing mutation")
    try:
        call_sites(record[:-1] + b"\x01", 0x5d4e420)
    except ValueError as error:
        check(str(error) == "non-cleanup action", "unexpected rejection")
    else:
        raise ValueError("accepted changed action")
    print("PASS slot reload, guarded calls, cold fragments and two LSDA controls", flush=True)


if __name__ == "__main__":
    replay()
