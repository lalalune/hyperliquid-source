"""Audit the three #115 queue comparisons. Only read the node as ELF data."""
import argparse
from hashlib import sha256
from pathlib import Path
import re
import struct
import sys

from build import HERE, MODES, PROBE, ROOT

sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uw

START, SIZE = 0x581AAB0, 505
PUSH = "list11Tx$LT$T$GT$4push17h"
# Offset, ELF type, symbol pattern, operand destination, GOT referent if any.
# The destinations are assertions about #115, never inputs to the compiled code.
LINKS = (
    (141, 9, "_rjem_malloc", 0x64DF480, 0x6355830),
    (448, 9, "_RNvNtCslNYArtu3iFV_5alloc5alloc18handle_alloc_error", 0x64DF490, 0x141E251),
    (457, 2, r"alloc_[0-9a-f]{32}\.llvm\.[0-9]+", 0x64B68E0, None),
    (463, 9, "_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow", 0x64DF520, 0x1681DA0),
    (487, 9, r"_ZN5alloc4sync16Arc\$LT\$T\$C\$A\$GT\$9drop_slow17h[0-9a-f]{16}E", 0x64E4CB8, 0x5A8E7C0),
    (495, 4, "_Unwind_Resume", 0x63F0A50, None),
    (501, 9, "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup", 0x64DF4C0, 0x1680CAB),
)
FIELDS = tuple((i, 4) for i, *_ in LINKS)
RELOC = {j for i, _ in FIELDS for j in range(i, i + 4)}
LOCATION = b"tokio/src/sync/mpsc/block.rs"
check = uw.require


def verify_image(target):
    frame = target.frame(START)
    check(frame["range"] == SIZE, "FDE extent")
    for va in (0x57E7A29, 0x57E7DD2):
        op, disp = struct.unpack("<Bi", target.body(va, 5))
        check(op == 0xE8 and va + 5 + disp == START, "caller")
    code = target.body(START, SIZE)
    for i, _, _, addr, got in LINKS:
        dest = START + i + 4 + struct.unpack_from("<i", code, i)[0]
        check(dest == addr, f"target displacement {i}")
        if got is not None:
            check(target.slots[addr] == hex(got), f"target GOT {i}")
    loc = target._offset(".data.rel.ro", 0x64B68E0)
    n, line, col = struct.unpack_from("<QII", target.data, loc + 8)
    pos = target._offset(".rodata", int(target.slots[0x64B68E0], 16))
    check((line, col) == (361, 36) and target.data[pos:pos+n].endswith(b"/" + LOCATION),
          "target overflow Location")
    plt = 0x63F0A50
    op, disp = struct.unpack_from("<2si", target.data, target._offset(".plt", plt))
    check(op == b"\xff\x25" and plt + 6 + disp == 0x64EE178, "PLT jump")
    sec = target.secs[".rela.plt"]
    dyn = list(target._symtab(".dynsym", ".dynstr"))
    entries = struct.iter_unpack("<QQq", target.data[sec["offset"]:][:sec["size"]])
    check([(info & 0xffffffff, dyn[info >> 32][0], add) for at, info, add in entries
           if at == 0x64EE178] == [(7, "_Unwind_Resume", 0)], "PLT import")
    return code, frame


def check_location(objects, key):
    (obj, sec, pos), = [(obj, sec, pos) for obj in objects for n, _, sec, pos, _ in obj.syms
                        if sec and obj.text(n) == key]
    n, line, col = struct.unpack_from("<QII", obj.section(sec), pos + 8)
    kind, symbol, add = obj.relocations(sec)[pos]
    _, _, index, offset, _ = obj.syms[symbol]
    check((kind, add, line, col) == (1, 0, 361, 36), "compiled Location")
    check(obj.section(index)[offset:offset+n] == LOCATION, "compiled file name")


def check_links(links):
    check(len(links) == len(LINKS), "relocation count")
    for (at, kind, symbol, add), (i, expect, pattern, _, _) in zip(links, LINKS):
        check((at, kind, add) == (i, expect, -4) and re.fullmatch(pattern, symbol) is not None,
              f"compiled field {i}")


def compare(body, code, expect_move):
    check(len(body) == len(code) == SIZE, "body size")
    check(all(not body[i] for i in RELOC), "nonzero compiler placeholder")
    fixed = [i for i in range(SIZE) if i not in RELOC and body[i] != code[i]]
    check(fixed == ([] if expect_move else list(range(386, 398))), "fixed bytes")
    check(uw.same_code(body, FIELDS, code) == expect_move, "outside fields")
    return sum(a == b for a, b in zip(body, code))


def check_unwind(have, frame):
    reason = uw.cause(have, frame)
    check(reason in ("equal", "padding") and uw.trimmed(have["cfa"]) == uw.trimmed(frame["cfa"]),
          f"unwind {reason}")
    return reason


def audit(build, mode, code, frame):
    deps = build / mode / "target/release/deps"
    objects = [uw.Object(p.read_bytes()) for p in sorted(deps.glob("pushprobe-*.rcgu.o"))]
    (obj, names, sec, off, size), = [
        (obj, names, sec, off, size) for obj in objects
        for names, sec, off, size in obj.functions() if any(PUSH in n for n in names)]
    check(sum(PUSH in n for n in names) == 14, "payload aliases")
    body, fields = obj.body(sec, off, size)
    check(fields == FIELDS, "compiler fields")
    links = [(pos - off, kind, obj.symbol(sym), add)
             for pos, (kind, sym, add) in sorted(obj.relocations(sec).items())
             if off <= pos < off + size]
    check_links(links)
    check_location(objects, links[2][2])
    have = obj.frame(sec, off)
    reason = check_unwind(have, frame)
    functions = re.compile(r"^define [^\n]*list11Tx[^\n]*4push17h.*?^}", re.M | re.S)
    calls = [line for p in deps.glob("pushprobe-*.ll") for f in functions.findall(p.read_text())
             for line in f.splitlines() if "@llvm.mem" in line and "%value, i64 24," in line]
    intrinsic = "memcpy" if mode == "move" else "memmove"
    check(len(calls) == 1 and "@llvm." + intrinsic + "." in calls[0], "copy lowering")
    raw = compare(body, code, mode == "move")
    expected = HERE / "candidate.bin" if mode == "move" else PROBE.parent / "bodies.bin"
    check(body == expected.read_bytes(), f"{mode} compiler body")
    print(mode, intrinsic, sha256(body).hexdigest(), f"raw {raw}/{SIZE}",
          f"unwind {reason} CFA {len(have['cfa'])}/{len(frame['cfa'])}",
          "14 aliases, 7 fields, block.rs:361:36")
    return links, have


def controls(body, code, links, have, frame):
    def reject(fn, *args):
        try:
            fn(*args)
        except ValueError:
            return
        raise ValueError("mutant accepted")

    for i in range(SIZE):
        altered = bytearray(body)
        altered[i] ^= 1
        reject(compare, altered, code, True)
    for j, (pos, kind, symbol, add) in enumerate(links):
        for item in [(pos + 1, kind, symbol, add), (pos, 1, symbol, add),
                     (pos, kind, "other", add), (pos, kind, symbol, add + 1)]:
            altered = links.copy()
            altered[j] = item
            reject(check_links, altered)
    for key in ("cfa", "cie", "lsda"):
        field = have[key]
        reject(check_unwind, {**have, key: bytes([field[0] ^ 1]) + field[1:]}, frame)
    print("rejected 505 byte flips, 28 relocation mutations and 3 unwind mutations")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    args = ap.parse_args()
    code, frame = verify_image(uw.load_target())
    print("#115", uw.SHA256, "0x581aab0..0x581aca9, two callers, seven destinations")
    for mode in MODES:
        links, have = audit(args.build, mode, code, frame)
        if mode == "move":
            controls((HERE / "candidate.bin").read_bytes(), code, links, have, frame)
