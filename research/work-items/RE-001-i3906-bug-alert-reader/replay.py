"""RE-001 #3906. Compare the BugAlertAck StrRead specialization without executing it."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import Object, SHA256, load_target, require  # noqa: E402

VA = 0x1596860
N = 2643
RAW = "06dd6885228d7413703c408d13205fc3468990e69bde32bee2e6e68f11cc72f3"
TEXT = {0x4680ab: b"code_location", 0x456640: b"last_seen_before",
        0x4325c4: b"\x0fmissing field `\xc0\x01`\0", 0x43351a: b"\x11duplicate field `\xc0\x01`\0"}
SLOTS = {0x64e08f8: 0x5c56b60, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab,
         0x64df520: 0x1681da0, 0x64df848: 0x1681e40}


def digest(data):
    return sha256(data).hexdigest()


def frame_record(frame):
    keys = ("range", "cfa", "cie", "personality", "lsda", "types", "sites", "filters")
    return json.loads(json.dumps({k: frame[k] for k in keys}, default=bytes.hex))


def extract(folder):
    found = []
    for path in sorted(folder.glob("*.rcgu.o.rcgu.o")):
        data = path.read_bytes()
        if b"BugAlertAck" not in data:
            continue
        obj = Object(data)
        for names, sec, off, size in obj.functions():
            for name in names:
                if all(a in name for a in ("StrRead", "deserialize_struct", "BugAlertAck", "Visitor")):
                    found.append((obj, name, sec, off, size))
    [(obj, name, sec, off, size)] = found
    raw, spans = obj.body(sec, off, size)
    require((off, size, digest(raw)) == (0, N, RAW), "complete compiled symbol")
    fields = []
    for pos, (kind, index, addend) in sorted(obj.relocations(sec).items()):
        sym = obj.symbol(index)
        # Retain the symbol name and, for local data, the section payload.
        _, _, sh, value, length = obj.syms[index]
        field = dict(offset=pos, width=4, kind=kind, addend=addend, symbol=sym)
        if kind == 2 and sh:
            data = obj.section(sh)
            field["payload"] = data[value:value+(length or len(data))].hex()
            field["pointers"] = sorted(obj.relocations(sh))
        fields.append(field)
    require(spans == tuple((f["offset"], 4) for f in fields), "relocation spans")
    return raw, name, fields, frame_record(obj.frame(sec, off))


def read(im, sec, addr, size):
    at = im._offset(sec, addr)
    im._offset(sec, addr+size-1)
    return im.data[at:at+size]


def context(im):
    require(im.fdes[VA]["end"] == VA+N, "FDE extent")
    for addr, value in TEXT.items():
        require(read(im, ".rodata", addr, len(value)) == value, "field spelling")
    for slot, dest in {**SLOTS, 0x63fee90: 0x4680b8, 0x63fee58: 0x5c4f180,
                       0x63ff5a8: 0x1500a00}.items():
        require(im.slots[slot] == hex(dest), "slot " + hex(slot))
    require(read(im, ".rodata", 0x4680b8, 34) == b"struct BugAlertAck with 2 elements", "Expected")
    require(read(im, ".plt", 0x63f0a50, 2) == b"\xff\x25", "resume PLT")


def reconstruct(im, raw, fields, frame):
    require(len(raw) == N and digest(raw) == RAW, "compiler body")
    require(frame == frame_record(im.frame(VA)), "unwind")
    require(Counter(f["kind"] for f in fields) == {2: 23, 4: 32, 9: 13}, "field counts")
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    allowed = {}
    for i in md.disasm(raw, VA):
        if i.imm_size == 4 and i.mnemonic in ("call", "jmp"):
            allowed[i.address+i.imm_offset-VA] = 4
        elif i.disp_size == 4 and any(op.type == cs.x86.X86_OP_MEM and
                                     op.mem.base == cs.x86.X86_REG_RIP for op in i.operands):
            allowed[i.address+i.disp_offset-VA] = 9 if i.mnemonic in ("call", "jmp") else 2
    placed = bytearray(raw)
    previous = -4
    for field in fields:
        pos, kind = field["offset"], field["kind"]
        require(previous+4 <= pos <= N-4 and allowed.get(pos) == kind, "operand")
        require((field["width"], field["addend"], raw[pos:pos+4]) == (4, -4, bytes(4)), "RELA")
        dest = int(field["destination"], 16)
        if kind == 4:
            require(dest in im.fdes or (dest == 0x63f0a50 and field["symbol"] == "_Unwind_Resume"),
                    "branch destination")
        elif kind == 9:
            require(dest in SLOTS, "GOT destination")
        elif dest in TEXT:
            if "payload" in field:
                require(bytes.fromhex(field["payload"]) == TEXT[dest], "literal")
        elif dest != 0x15ebba0:
            require(dest in (0x63fee40, 0x63fee90, 0x63ff590, 0x63ff260, 0x63ff560, 0x63ff578),
                    "relro object")
            body = bytes.fromhex(field["payload"])
            linked = read(im, ".data.rel.ro", dest, len(body))
            require(len(field["pointers"]) == 1 and dest+field["pointers"][0] in im.slots, "data pointer")
            if len(body) != 24:
                require(body == linked, "descriptor words")
            else:
                # The build paths differ. Keep the full target fields for review.
                require(struct.unpack_from("<II", body, 16) == struct.unpack_from("<II", linked, 16), "line and column")
                require(field["location"] == list(struct.unpack_from("<QII", linked, 8)), "Location")
        struct.pack_into("<i", placed, pos, dest + field["addend"] - (VA+pos))
        previous = pos
    require(placed == im.body(VA, N), "placed body")
    return bytes(placed)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--objects", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    im = load_target()
    context(im)
    if args.objects:
        raw, name, fields, frame = extract(args.objects)
        # Linked addresses are observations from #115, not predictions of a linker.
        linked = im.body(VA, N)
        for f in fields:
            pos = f["offset"]
            dest = VA+pos+struct.unpack_from("<i", linked, pos)[0]-f["addend"]
            f["destination"] = hex(dest)
            if dest in (0x63ff260, 0x63ff560, 0x63ff578):
                f["location"] = list(struct.unpack("<QII", read(im, ".data.rel.ro", dest+8, 16)))
    else:
        require(not args.write, "--write requires --objects")
        raw = (HERE / "raw.bin").read_bytes()
        doc = json.loads((HERE / "records.json").read_bytes())
        name, fields, frame = doc["symbol"], doc["fields"], doc["frame"]
    placed = reconstruct(im, raw, fields, frame)
    equal = sum(x == y for x, y in zip(raw, placed))
    doc = dict(target_sha256=SHA256, start=VA, end=VA+N, symbol=name, fields=fields, frame=frame,
               raw_sha256=digest(raw), placed_sha256=digest(placed), equal_before=equal)
    print("node #115", SHA256, flush=True)
    print(hex(VA), hex(VA+N), "raw", equal, "fixed", N-4*len(fields), "placed", N, digest(placed), flush=True)
    print("fields", len(fields), "unwind sites", len(frame["sites"]), "CFA/CIE/LSDA exact", flush=True)
    for path, result in (("raw.bin", raw), ("placed.bin", placed),
                         ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.write:
            (HERE / path).write_bytes(result)
        require((HERE / path).read_bytes() == result, path)
    print("PASS", flush=True)


if __name__ == "__main__":
    main()
