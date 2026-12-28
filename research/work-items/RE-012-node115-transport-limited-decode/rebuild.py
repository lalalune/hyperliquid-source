"""RE-012 #3911. Rebuild the limited greeting decode wrapper 0x2700010 and place it.

Every operand is predicted without reading the compared function.
"""
import argparse
import collections
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-registry-keys"))
from replay import SHA256, Units, compare, displacement, image, require, sha, stable

DECODER = HERE.parent / "RE-012-node115-transport-greeting-decode"
START, END = 0x2700010, 0x27005D1
# The next wrapper decodes another message type with the same template.
SIBLING = (0x27005E0, 0x2700CB6)
# Source relocation offset to the sibling instruction doing the same operation.
SITES = {
    0x26: 0x2700605, 0x4E: 0x2700623, 0x7E: 0x2700658, 0xB2: 0x270068C, 0xB8: 0x2700693,
    0x255: 0x27008CC, 0x299: 0x2700905, 0x2A4: 0x270090F, 0x2E9: 0x2700964, 0x2F5: 0x2700973,
    0x2FC: 0x270097A, 0x307: 0x2700989, 0x30E: 0x270098F, 0x31F: 0x27009A6, 0x326: 0x27009AD,
    0x32D: 0x27009B4, 0x33D: 0x27009C8, 0x349: 0x27009D3, 0x359: 0x27009DF, 0x360: 0x27009E5,
    0x463: 0x2700B49, 0x46D: 0x2700B51, 0x4B8: 0x2700B7F, 0x4C3: 0x2700B8B, 0x4CA: 0x2700B91,
    0x507: 0x2700BC0, 0x525: 0x2700BCA, 0x531: 0x2700BD6, 0x53A: 0x2700BDF, 0x546: 0x2700BEB,
    0x54C: 0x2700BF2, 0x555: 0x2700BFA, 0x55B: 0x2700C01, 0x562: 0x2700C09, 0x56E: 0x2700C15,
    0x574: 0x2700C1C, 0x584: 0x2700C44, 0x58C: 0x2700C4C, 0x5A1: 0x2700C94, 0x5AF: 0x2700CA2,
    0x5B7: 0x2700CAB, 0x5BD: 0x2700CB0,
}
SCHEDULER, DECODE, DROP = 0x5D, (0xED, 0x186, 0x3D0), 0x599
SIBLING_SCHEDULER = 0x2700634
TLS = (0x7E, 0x360, 0x46D, 0x4CA)
# Out-of-line destructor of Result<TcpGreeting, DecodeError>. Two fields differ
# between its clones: the deallocator slot and the io::Error destructor.
RESULT_DROP = bytes.fromhex("0fb60783f812740583f80f7301c3741a83f81074f8488b77084885f674ef"
                            "488b7f1031d2ff2500000000488b7f10e900000000")
RESULT_FIELDS = (38, 47)


def capture(directory):
    units = Units(directory, "limited-decode")
    name, = (n for n in units.all if n.startswith("_ZN14limited_decode14limited_decode"))
    obj, name, section, source = units.func(None, (name, "", 0, 0, 0))
    refs = [dict(offset=off, kind=kind, addend=add, symbol=stable(symbol[0]))
            for off, kind, add, symbol in obj.rela(section)]
    return source, dict(symbol=stable(name), relocations=refs)


def operand(im, pc):
    """Return the operation class and destination of one sibling instruction."""
    require(SIBLING[0] <= pc < SIBLING[1], "sibling site")
    code = im.read(pc, 7)
    if code[0] == 0xE8:
        return "call", displacement(pc, code, 1)
    if code[:2] == b"\xff\x15":
        return "got", displacement(pc, code, 2)
    if code[:2] == b"\x8b\x05":
        return "load", displacement(pc, code, 2)
    if code[:2] == b"\x48\xc7" and code[2] & 0xF8 == 0xC0:
        return "tls", struct.unpack_from("<i", code, 3)[0]
    require(code[0] in (0x48, 0x4C) and code[1] == 0x8D and code[2] & 0xC7 == 5, "sibling LEA")
    return "lea", displacement(pc, code, 3)


def source_class(source, off, kind):
    if kind == 22:
        require(source[off-3:off-1] == b"\x48\x8b" and source[off-1] & 0xC7 == 5, "TLS load")
        return "tls"
    if source[off-1] == 0xE8:
        return "call"
    if source[off-2:off] == b"\xff\x15":
        return "got"
    if source[off-2:off] == b"\x8b\x05":
        return "load"
    require(source[off-3] in (0x48, 0x4C) and source[off-2] == 0x8D and source[off-1] & 0xC7 == 5,
            f"operation {off:#x}")
    return "lea"


def outside_calls(im, targets):
    """Count direct calls and jumps to each target, skipping the compared FDE."""
    text = im.named[".text"]
    low, high = text["address"], text["address"] + text["size"]
    found = collections.Counter()
    for a, b in ((low, START), (END, high)):
        data = im.read(a, b - a)
        for m in re.finditer(b"[\xe8\xe9]", data):
            at = m.start()
            if at + 5 <= len(data):
                dest = a + at + 5 + struct.unpack_from("<i", data, at + 1)[0]
                if dest in targets:
                    found[dest] += 1
    return found


def same(body, code, fields):
    masked = {f + i for f in fields for i in range(4)}
    return len(body) == len(code) and all(
        i in masked or x == y for i, (x, y) in enumerate(zip(body, code)))


def leftover(im, family):
    """Each clone serves one caller. Take the one without a caller elsewhere."""
    calls = outside_calls(im, set(family))
    free = [a for a in family if not calls[a]]
    require(len(free) == 1 and all(calls[a] == 1 for a in family if a not in free), "elimination")
    return free[0]


def predict(im, source, obj):
    refs = {r["offset"]: r for r in obj["relocations"]}
    symbols = {}
    for off, pc in SITES.items():
        kind, value = operand(im, pc)
        require(kind == source_class(source, off, refs[off]["kind"]), f"operation {off:#x}")
        # Operands 20 past the cell already include the state offset of 24.
        symbols[off] = value - (refs[off]["addend"] + 4 if kind != "tls" else 0)

    _, seed = operand(im, SIBLING_SCHEDULER)
    size = im.fde_ends[seed] - seed
    body = im.read(seed, size)
    schedulers = sorted(a for a, e in im.fde_ends.items() if e - a == size
                        and sum(x != y for x, y in zip(im.read(a, size), body)) < 64)
    symbols[SCHEDULER] = leftover(im, schedulers)

    # The decoder body was placed and registered in an earlier packet.
    row = bytes.fromhex((DECODER / "placed-decoder/placed.hex").read_text(encoding="utf-8"))[:414]
    hits = [a for a, e in im.fde_ends.items() if e - a == 414 and im.read(a, 414) == row]
    require(len(hits) == 1, "greeting decoder")
    for off in DECODE:
        symbols[off] = hits[0]

    drops = sorted(a for a, e in im.fde_ends.items() if e - a == len(RESULT_DROP)
                   and same(im.read(a, e - a), RESULT_DROP, RESULT_FIELDS))
    symbols[DROP] = leftover(im, drops)
    require(sorted(symbols) == sorted(refs), "relocation coverage")
    return dict(sorted(symbols.items())), dict(schedulers=schedulers, drops=drops)


def place(source, refs, symbols):
    require(len(source) == END - START and [r["offset"] for r in refs] == sorted(symbols),
            "placement coverage")
    body = bytearray(source)
    for r in refs:
        off, kind = r["offset"], r["kind"]
        require(source[off:off+4] == bytes(4) and kind in (2, 4, 9, 22), "unlinked field")
        if kind == 22:
            # psABI initial-exec to local-exec: mov r, [rip+x] becomes mov r, imm32.
            require(source[off-3:off-1] == b"\x48\x8b" and source[off-1] & 0xC7 == 5
                    and r["addend"] == -4, "TLS load")
            body[off-2:off] = bytes((0xC7, 0xC0 | source[off-1] >> 3 & 7))
            struct.pack_into("<i", body, off, symbols[off])
        else:
            struct.pack_into("<i", body, off, symbols[off] + r["addend"] - (START + off))
    return bytes(body)


def build(im, source, obj):
    require(im.exact_fde(START) == (START, END), "wrapper FDE")
    require(im.exact_fde(SIBLING[0]) == SIBLING, "sibling FDE")
    symbols, candidates = predict(im, source, obj)
    placed = place(source, obj["relocations"], symbols)
    target = im.read(START, END - START)
    return placed, dict(
        target_sha256=SHA256, start=START, end=END, object=obj, object_sha256=sha(source),
        object_raw_equal_bytes=sum(a == b for a, b in zip(source, target)),
        target_body_sha256=sha(target), placed_sha256=sha(placed),
        symbols={str(k): v for k, v in symbols.items()}, candidates=candidates,
        comparison=compare(placed, target, []))


def replay(directory=None, write=False):
    paths = [HERE / n for n in ("rebuilt.hex", "placed.hex", "records.json")]
    if directory:
        source, obj = capture(directory)
    else:
        source, obj = bytes.fromhex(paths[0].read_text(encoding="utf-8")), json.loads(paths[2].read_text(encoding="utf-8"))["object"]
    placed, row = build(image(), source, obj)
    if write:
        require(directory is not None, "writing requires a rebuild")
        paths[0].write_text(source.hex() + "\n", encoding="utf-8")
        paths[1].write_text(placed.hex() + "\n", encoding="utf-8")
        paths[2].write_text(json.dumps(row, indent=1) + "\n", encoding="utf-8")
    require(row == json.loads(paths[2].read_text(encoding="utf-8")) and placed == bytes.fromhex(paths[1].read_text(encoding="utf-8"))
            and source == bytes.fromhex(paths[0].read_text(encoding="utf-8")), "replay drift")
    require(row["comparison"]["raw_equal"], "placed code")
    return row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result = replay(args.target_dir, args.write)
    print(HERE.name, SHA256, hex(START), hex(END))
    print("object raw", result["object_raw_equal_bytes"], "placed", result["comparison"])
