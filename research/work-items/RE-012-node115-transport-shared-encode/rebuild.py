"""RE-012 #3911. Rebuild the shared greeting encoder 0x2700cc0 and place it.

Every operand is predicted without reading the compared function.
"""
import argparse
import collections
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-registry-keys"))
from replay import SHA256, Units, compare, displacement, image, require, sha, stable

REJECTION = HERE.parent / "RE-012-node115-transport-rejection-encode"
cleanup = runpy.run_path(str(HERE.parent / "RE-012-node115-transport-rejection-placement/rebuild.py"))
START, END = 0x2700CC0, 0x2701045
DECODER = (0x2700010, 0x27005D1)
CALLER = 0x2B7A182
# Source relocation offset to the instruction in the greeting decoder that
# performs the same operation. The decoder is a different FDE.
SITES = {
    28: 0x2700035, 55: 0x270005B, 99: 0x270008B, 151: 0x27000BF, 157: 0x27000C6,
    190: 0x2700264, 232: 0x27002A8, 243: 0x27002B2, 411: 0x27002F6, 423: 0x2700302,
    430: 0x2700309, 441: 0x2700315, 448: 0x270031B, 465: 0x270032C, 472: 0x2700333,
    479: 0x270033A, 495: 0x270034B, 507: 0x2700356, 518: 0x2700367, 530: 0x270036D,
    608: 0x2700472, 634: 0x270047A, 660: 0x27004C5, 671: 0x27004D1, 678: 0x27004D7,
    718: 0x2700516, 730: 0x2700532, 742: 0x270053E, 751: 0x2700547, 763: 0x2700553,
    769: 0x270055A, 778: 0x270056F, 797: 0x2700592, 805: 0x270059A, 846: 0x27005C6,
    869: 0x27005AF, 883: 0x27005BD, 891: 0x27005C6, 897: 0x27005CB,
}
SCHEDULER, SIZED, TABLE, FREE, IO_DROP, DROP = 70, (177, 601), 321, (356, 838), 366, 861
TLS = (99, 530, 634, 678)


def capture(directory):
    units = Units(directory, "rejection")
    name, = (n for n in units.all if n.startswith("_ZN9rejection6shared"))
    root = units.func(None, (name, "", 0, 0, 0))
    poll = units.child(root, 3, "13write_bincode")
    obj, name, section, source = encoder = units.child(poll, 67, "5write6encode")
    refs, arms = [], []
    for off, kind, addend, (symbol, sec, value, _, _) in obj.rela(section):
        refs.append(dict(offset=off, kind=kind, addend=addend, symbol=stable(symbol)))
        if off == TABLE:
            for pos, k, a, (_, dest, v, _, _) in obj.rela(sec):
                require(pos == 4 * len(arms) and k == 2 and dest == section, "table PC32")
                arms.append(v + a - pos)
    require(len(arms) == 8, "cleanup arms")
    # The error destructor fixes the shape used to find the cleanup pair.
    owner, _, sec, body = units.child(encoder, DROP, "EncodeError")
    (_, _, _, table), *_ = owner.rela(sec)
    inner = [v + a - pos for pos, _, a, (_, _, v, _, _) in owner.rela(table[1])]
    return source, dict(symbol=stable(name), relocations=refs, cleanup_offsets=arms,
                        destructor=dict(body=body.hex(), offsets=inner))


def check_rejection(directory):
    """The same build must still give the registered 383-byte sibling."""
    units = Units(directory, "rejection")
    name, = (n for n in units.all if n.startswith("_ZN9rejection6inline"))
    poll = units.child(units.func(None, (name, "", 0, 0, 0)), 3, "13write_bincode")
    obj, _, section, source = units.child(poll, 67, "5write6encode")
    old = json.loads((REJECTION / "records.json").read_text(encoding="utf-8"))["object"]["relocations"]
    require(source == bytes.fromhex((REJECTION / "rebuilt.hex").read_text(encoding="utf-8"))
            and [list(r[:3]) for r in obj.rela(section)]
            == [[r["offset"], r["kind"], r["addend"]] for r in old], "rejection sibling")


def decoder_operand(im, pc):
    """Return the opcode class and destination of one decoder instruction."""
    require(DECODER[0] <= pc < DECODER[1], "decoder site")
    code = im.read(pc, 7)
    if code[0] == 0xE8:
        return "call", displacement(pc, code, 1)
    if code[:2] == b"\xff\x15":
        return "got", displacement(pc, code, 2)
    if code[:2] == b"\x8b\x05":
        return "load", displacement(pc, code, 2)
    if code[:2] == b"\x48\xc7" and code[2] & 0xF8 == 0xC0:
        return "tls", struct.unpack_from("<i", code, 3)[0]
    require(code[0] in (0x48, 0x4C) and code[1] == 0x8D and code[2] & 0xC7 == 5, "decoder LEA")
    return "lea", displacement(pc, code, 3)


def source_class(source, off, kind):
    if kind == 22:
        require(source[off-3:off-1] == b"\x48\x8b" and source[off-1] & 0xC7 == 5, "TLS load")
        return "tls"
    if source[off-1] == 0xE8:
        return "call"
    if source[off-2:off] == b"\xff\x15":
        return "got"
    return "load" if source[off-2:off] == b"\x8b\x05" else "lea"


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


def scheduler(im):
    # The decoder enters 0x2451fc0. Tokio emits one such 510-byte check per
    # closure type, so each has a single caller. Take the one left over.
    _, seed = decoder_operand(im, 0x270006C)
    size = im.fde_ends[seed] - seed
    body = im.read(seed, size)
    family = [a for a, e in im.fde_ends.items() if e - a == size
              and sum(x != y for x, y in zip(im.read(a, size), body)) < 64]
    calls = outside_calls(im, set(family))
    free = [a for a in family if not calls[a]]
    require(len(free) == 1 and all(calls[a] == 1 for a in family if a not in free),
            "scheduler elimination")
    return free[0], sorted(family)


def sized(im):
    # Registered two-pass body for the shared handle, matched in an earlier packet.
    packet = HERE.parent / "RE-012-node115-greeting-write"
    row = json.loads((packet / "records.json").read_text(encoding="utf-8"))["records"][2]
    code = bytes.fromhex((packet / "rebuilt.hex").read_text(encoding="utf-8"))[494:494+329]
    masked = {r["offset"] + i for r in row["relocations"] for i in range(4)}
    hits = []
    for a, e in im.fde_ends.items():
        if e - a == len(code):
            body = im.read(a, len(code))
            if all(i in masked or body[i] == code[i] for i in range(len(code))):
                hits.append(a)
    require(len(hits) == 1, "two-pass encoder")
    return hits[0]


def find_table(im, arms):
    sec = im.named[".rodata"]
    data = im.read(sec["address"], sec["size"] // 4 * 4)
    hits = []
    for i, (word,) in enumerate(struct.iter_unpack("<i", data)):
        address = sec["address"] + 4*i
        if word + address == START + arms[0] and 4*i + 32 <= len(data):
            if [x + address - START for x in struct.unpack_from("<8i", data, 4*i)] == arms:
                hits.append(address)
    require(len(hits) == 1, "unique dispatch table")
    return hits[0]


def predict(im, source, obj):
    refs = {r["offset"]: r for r in obj["relocations"]}
    symbols = {}
    for off, pc in SITES.items():
        kind, value = decoder_operand(im, pc)
        require(kind == source_class(source, off, refs[off]["kind"]), f"operation {off}")
        # Operands 20 past the cell already include the state offset of 24.
        symbols[off] = value - (refs[off]["addend"] + 4 if kind != "tls" else 0)
    symbols[SCHEDULER], family = scheduler(im)
    for off in SIZED:
        symbols[off] = sized(im)
    symbols[TABLE] = find_table(im, obj["cleanup_offsets"])
    slot, = (s for s, d in im.relative().items() if d == 0x635DE30 and 0x64DF000 <= s < 0x64E0000)
    drops = cleanup["drop_candidates"](im, obj["destructor"], slot)
    ranked = sorted(drops, key=lambda p: abs(p[0] - START))
    require(len(ranked) == 2, "cleanup pairs")
    symbols[DROP], symbols[IO_DROP] = ranked[0]
    for off in FREE:
        symbols[off] = slot
    require(sorted(symbols) == sorted(refs), "relocation coverage")
    return dict(sorted(symbols.items())), dict(schedulers=family, drops=[list(p) for p in ranked])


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
    require(im.exact_fde(START) == (START, END), "encoder FDE")
    require(im.exact_fde(DECODER[0]) == DECODER, "decoder FDE")
    call = im.read(CALLER, 5)
    require(call[0] == 0xE8 and displacement(CALLER, call, 1) == START, "greeting caller")
    symbols, candidates = predict(im, source, obj)
    placed = place(source, obj["relocations"], symbols)
    target = im.read(START, END - START)
    raw = sum(a == b for a, b in zip(source, target))
    return placed, dict(
        target_sha256=SHA256, start=START, end=END, caller=CALLER, object=obj,
        object_sha256=sha(source), object_raw_equal_bytes=raw, target_body_sha256=sha(target),
        placed_sha256=sha(placed), symbols={str(k): v for k, v in symbols.items()},
        candidates=candidates, comparison=compare(placed, target, []))


def replay(directory=None, write=False):
    paths = [HERE / n for n in ("rebuilt.hex", "placed.hex", "records.json")]
    if directory:
        source, obj = capture(directory)
        check_rejection(directory)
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
