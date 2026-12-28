"""RE-012 #3911. Predict all rejection wrapper operands before comparing it."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "RE-012-node115-transport-rejection-encode"
probe = runpy.run_path(str(OLD / "rebuild.py"))
START, END, require, displacement, sha = (probe[k] for k in (
    "START", "END", "require", "displacement", "sha"))
SHARED = 0x2700CC0
# Instruction starts in the separate Arc greeting path.
SITES = {
    28: 0x2700CDB, 62: 0x2700D7D, 104: 0x2700DA7, 115: 0x2700DB1,
    227: 0x2700E22, 260: 0x2700E7D, 277: 0x2700E8E, 284: 0x2700E95,
    291: 0x2700E9C, 307: 0x2700EAD, 344: 0x2701004, 352: 0x270100D,
    373: 0x270103A, 379: 0x270103F,
}


def cleanup_object(directory):
    units = probe["Units"](directory, "rejection")
    root, = (n for n in units.all if n.startswith("_ZN9rejection6inline"))
    fn = units.func(None, (root, "", 0, 0, 0))
    for off, fragment in ((3, "13write_bincode"), (67, "5write6encode"), (365, "EncodeError")):
        fn = units.child(fn, off, fragment)
    obj, _, sec, body = fn
    refs = []
    for pos, k, add, sym in obj.rela(sec):
        refs.append((pos, k, add))
        if pos == 6:
            table = sym[1]
    require(refs == [(6, 2, -4), (33, 9, -4), (54, 9, -4), (63, 4, -4)], "drop fields")
    offsets = []
    for pos, k, add, (_, target, value, _, _) in obj.rela(table):
        require(pos == 4 * len(offsets) and k == 2 and target == sec, "drop table PC32")
        offsets.append(value + add - pos)
    require(len(offsets) == 8, "eight drop arms")
    return dict(body=body.hex(), offsets=offsets)


def shared_operands(im):
    require(im.exact_fde(SHARED) == (SHARED, SHARED + 901), "shared FDE")
    result = {}
    for off, pc in SITES.items():
        code = im.read(pc, 7)
        if off in (115, 227, 307, 344, 379):
            require(code[:2] == (b"\x8b\x05" if off == 115 else b"\xff\x15"), "GOT or state")
            at = 2
        elif off in (260, 277, 284, 291):
            require(code[:2] in (b"\x48\x8d", b"\x4c\x8d"), "cache LEA")
            at = 3
        else:
            require(code[0] == 0xe8, "direct call")
            at = 1
        result[off] = displacement(pc, code, at)
    require(result[115] == result[277] == result[260] + 24 and result[28] == result[62]
            and result[227] == result[344] and result[352] == result[373], "shared references")
    return result


def find_table(im, offsets):
    # Each entry is relative to the table base. The first entry predicts
    # a candidate base, the following seven constrain it independently.
    sec = im.named[".rodata"]
    base = sec["address"]
    data = im.read(base, sec["size"])
    hits = []
    for i, (word,) in enumerate(struct.iter_unpack("<i", data[:len(data)//4*4])):
        address = base + 4*i
        if word + address == START + offsets[0] and 4*i+32 <= len(data):
            if [x + address - START for x in struct.unpack_from("<8i", data, 4*i)] == offsets:
                hits.append(address)
    require(len(hits) == 1, "unique dispatch table")
    return hits[0]


def helper(im):
    # The inline greeting two-pass encoder is independently registered at 0x58238a0.
    # A 534-byte conditional blocking instance calls the same operation on both paths.
    def calls(a):
        code = im.read(a, 5)
        return code[0] == 0xe8 and displacement(a, code, 1) == 0x58238A0

    hits = [a for a, end in im.fde_ends.items() if end-a == 534 and calls(a+147) and calls(a+309)]
    require(len(hits) == 1, "blocking helper")
    return hits[0]


def drop_candidates(im, cleanup, free):
    body = bytes.fromhex(cleanup["body"])
    hits = []
    for a, end in im.fde_ends.items():
        if end-a != len(body):
            continue
        target = im.read(a, len(body))
        if target[:6] != body[:6]:
            continue
        jt, io = (displacement(a, target, off) for off in (6, 63))
        candidate = bytearray(body)
        for pos, addr in ((6, jt), (33, free), (54, free), (63, io)):
            struct.pack_into("<i", candidate, pos, addr - (a+pos+4))
        if candidate != target:
            continue
        arms = [x+jt-a for x in struct.unpack("<8i", im.read(jt, 32))]
        if arms == cleanup["offsets"]:
            hits.append((a, io))
    return sorted(hits, key=lambda pair: abs(pair[0]-START))


def place(source, refs, symbols):
    require(len(source) == END-START and [r["offset"] for r in refs] == sorted(symbols),
            "placement coverage")
    body = bytearray(source)
    for r in refs:
        off = r["offset"]
        require(source[off:off+4] == bytes(4), "unlinked field")
        struct.pack_into("<i", body, off, symbols[off] + r["addend"] - (START + off))
    return bytes(body)


def predict(im, obj, cleanup):
    symbols = shared_operands(im)
    for off in (115, 277):
        symbols[off] -= 24  # The object addends already include the state offset.
    symbols[49] = helper(im)
    symbols[192] = find_table(im, obj["cleanup_offsets"])
    drops = drop_candidates(im, cleanup, symbols[227])
    require(len(drops) == 2 and abs(drops[0][0]-START) < abs(drops[1][0]-START), "drop ambiguity")
    symbols[365], symbols[237] = drops[0]
    return symbols, drops


def build(im, source, obj, cleanup):
    symbols, drops = predict(im, obj, cleanup)
    refs = obj["relocations"]
    placed = place(source, refs, symbols)
    require(im.exact_fde(START) == (START, END), "wrapper extent")
    target = im.read(START, len(source))
    require(placed == target, "placed code")
    return placed, dict(target_sha256=probe["SHA256"], start=START, end=END,
                        object_sha256=sha(source), cleanup=cleanup, drop_candidates=[list(p) for p in drops],
                        symbols={str(k): v for k, v in sorted(symbols.items())},
                        placed_sha256=sha(placed), comparison=probe["compare"](placed, target, []))


def replay(directory, write):
    path = HERE / "records.json"
    code = HERE / "placed.hex"
    source = bytes.fromhex((OLD / "rebuilt.hex").read_text(encoding="utf-8"))
    obj = json.loads((OLD / "records.json").read_text(encoding="utf-8"))["object"]
    if directory:
        require(probe["capture"](directory) == (source, obj), "compiler drift")
        cleanup = cleanup_object(directory)
    else:
        cleanup = json.loads(path.read_text(encoding="utf-8"))["cleanup"]
    placed, row = build(probe["image"](), source, obj, cleanup)
    if write:
        require(directory is not None, "writing needs a build")
        path.write_text(json.dumps(row, indent=2) + "\n", encoding="utf-8")
        code.write_text(placed.hex() + "\n", encoding="utf-8")
    require(row == json.loads(path.read_text(encoding="utf-8")) and placed == bytes.fromhex(code.read_text(encoding="utf-8")),
            "placement drift")
    return row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result = replay(args.target_dir, args.write)
    print(HERE.name, probe["SHA256"], hex(START), result["comparison"])
