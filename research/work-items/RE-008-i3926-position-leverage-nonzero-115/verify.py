#!/usr/bin/env python3
"""Replay the node #115 position leverage decoders offline and ask: can a stored
position ever carry leverage 0?  Nothing from the target is executed; its bytes
are interpreted by tools/x86_115.py."""
import hashlib, json, pathlib, struct, sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

RMP, JSON = 0x17B62B0, 0x420AA40            # `l` decoders: MessagePack, JSON
RMP_C, RMP_I = 0x17E4BB0, 0x1A0EA30         # MessagePack variant bodies
JSON_I = 0x3FA6100                          # JSON struct-variant visitor
RMP_INT, JSON_INT = 0x34861D0, 0x3EF32A0    # integer readers
SLOT, EXPECTED, TEXT_FN, TEXT = 0x64E25D8, 0x646C050, 0x38DBAA0, 0x9451AD
RMP_ERR, JSON_ERRS = 0x3046740, (0x5C54BD0, 0x5C54C30)
BRANCHES = (0x3486237, 0x34862E0, 0x3486358, 0x34862AC, 0x348645C, 0x34863B1, 0x3EF33D9)
VALUES = (0, 1, 2, 19, 20, 21, 127, 128, 255, 256, 65535, 65536, 2**31 - 1, 2**31,
          2**32 - 1, 2**32, 2**63, 2**64 - 1)
D, OUT, BUF, SCRATCH = (x.HEAP_BASE + k for k in (0, 0x100, 0x200, 0x400))


def require(ok, what):
    if not ok:
        raise SystemExit("FAIL: " + what)


class Refused(Exception):
    pass


class Stops:
    def __contains__(self, target):
        return target != RMP_ERR and target not in JSON_ERRS


class Cpu(x.Machine):
    def __init__(self, image, relative, patches=None):
        super().__init__(image, patches)
        self.real = Stops()
        self.memory.statics.update({k: v for k, v in relative.items() if 0x64D0000 <= k < 0x6500000})
        self.slots = {JSON_ERRS[0]: self.json_error, JSON_ERRS[1]: self.json_error}
        self.calls = {RMP_ERR: self.rmp_error}

    def rmp_error(self, c):
        m, args = c.memory, c.regs[x.RDX]
        found, expected = m.read(args, 8), m.read(args + 0x10, 8)
        raise Refused("found(tag=%d,value=%d) expected=%#x" % (m.read(found, 1), m.read(found + 8, 8), m.read(expected + 8, 8)))

    def json_error(self, c):
        m, found = c.memory, c.regs[x.RDI]
        raise Refused("found(tag=%d,value=%d) expected=%#x" % (m.read(found, 1), m.read(found + 8, 8), c.regs[x.RDX]))


def replay(image, relative, codec, payload, patches=None):
    cpu = Cpu(image, relative, patches)
    m = cpu.memory
    m.put_bytes(D, bytes(0x60))
    m.put_bytes(OUT, b"\xee" * 0x40)
    m.put_bytes(BUF, payload + bytes(16))
    if codec == "rmp":      # rmp_serde reader: cursor +0x10, left +0x18, no cached marker, depth 1024
        for at, size, value in ((0x10, 8, BUF), (0x18, 8, len(payload)), (0x20, 1, 1), (0x22, 2, 1024)):
            m.write(D + at, size, value)
        entry, at = RMP, 8
    else:                   # serde_json slice reader: scratch +0, slice +0x18, length +0x20, index +0x28, depth 128
        for at, size, value in ((0, 8, 0x80), (8, 8, SCRATCH), (0x18, 8, BUF), (0x20, 8, len(payload)), (0x49, 1, 128)):
            m.write(D + at, size, value)
        entry, at = JSON, 0
    try:
        cpu.run(entry, {x.RDI: OUT, x.RSI: D})
    except Refused as error:
        return "refuse " + str(error)
    except (x.Halt, x.EvidenceError) as error:   # only mutated code gets here
        return "stop " + str(error)
    if codec == "rmp" and m.read(OUT, 1) != 9:
        return "error tag=%d" % m.read(OUT, 1)
    if codec == "json" and m.read(OUT, 4) > 1:
        return "error tag=%d" % m.read(OUT, 4)
    tag, leverage, raw = m.read(OUT + at, 4), m.read(OUT + at + 4, 4), m.read(OUT + at + 8, 8)
    return "ok %s leverage=%d%s" % ("IC"[tag == 0], leverage, "" if tag == 0 else " raw_usd=%d" % raw)


def rmp_ints(n):
    forms = []
    if n < 128:
        forms.append(("fixpos", bytes([n])))
    for name, marker, size in (("u8", 0xCC, 1), ("u16", 0xCD, 2), ("u32", 0xCE, 4), ("u64", 0xCF, 8)):
        if n < 1 << 8 * size:
            forms.append((name, bytes([marker]) + n.to_bytes(size, "big")))
    for name, marker, size in (("i8", 0xD0, 1), ("i16", 0xD1, 2), ("i32", 0xD2, 4), ("i64", 0xD3, 8)):
        if n < 1 << 8 * size - 1:
            forms.append((name, bytes([marker]) + n.to_bytes(size, "big")))
    return forms


def vectors():
    rows = []
    for n in VALUES:
        for name, enc in rmp_ints(n):
            rows.append(("rmp", "C", name, n, b"\x81\xa1C" + enc))
            rows.append(("rmp", "I", name, n, b"\x81\xa1I\x82\xa1l" + enc + b"\xa1u\x07"))
        rows.append(("json", "C", "dec", n, b'{"C":%d}' % n))
        rows.append(("json", "I", "dec", n, b'{"I":{"l":%d,"u":7}}' % n))
        rows.append(("json", "I", "long", n, b'{"I":{"leverage":%d,"raw_usd":7}}' % n))
    for n in (0, 1, 20):    # the struct variant written as a two-element array
        rows.append(("rmp", "I", "array", n, b"\x81\xa1I\x92" + bytes([n]) + b"\x07"))
    rows.append(("rmp", "C", "fixneg", -1, b"\x81\xa1C\xff"))
    rows.append(("rmp", "C", "i8", -1, b"\x81\xa1C\xd0\xff"))
    rows.append(("json", "C", "dec", -1, b'{"C":-1}'))
    return rows


def run(image, relative, patches=None):
    return ["%s %s %s %d %s => %s" % (codec, variant, form, n, payload.hex(), replay(image, relative, codec, payload, patches))
            for codec, variant, form, n, payload in vectors()]


def branch_flip(image, va):
    """Invert one conditional jump (short 7x or near 0f 8x)."""
    at = image.offset(va)
    if image.blob[at] == 0x0F:
        va, at = va + 1, at + 1
        require(image.blob[at] & 0xF0 == 0x80, "near jcc at %#x" % va)
    else:
        require(image.blob[at] & 0xF0 == 0x70, "short jcc at %#x" % va)
    return {va: image.blob[at] ^ 1}


def edges(image, start, kind, target):
    """Addresses in the exact FDE at `start` that call or jump to `target`."""
    low, high = image.exact_fde(start)
    blob, base, found = image.blob, image.offset(low), []
    for va in range(low, high - 5):
        at = base + va - low
        if kind == "slot" and blob[at] == 0xFF and blob[at + 1] in (0x15, 0x25):
            if va + 6 + struct.unpack_from("<i", blob, at + 2)[0] == target:
                found.append(va)
        if kind == "call" and blob[at] == 0xE8 and va + 5 + struct.unpack_from("<i", blob, at + 1)[0] == target:
            found.append(va)
    return found


def main():
    image = x.load_image()
    relative = image.relative()
    out = ["target sha256 " + hashlib.sha256(image.blob).hexdigest()]
    require(relative[SLOT] == RMP_INT and relative[EXPECTED + 0x18] == TEXT_FN, "relocations")
    at = image.offset(TEXT_FN)
    require(bytes(image.blob[at + 11:at + 23]) == bytes.fromhex("488d35fb9606fdba0d000000"), "expected text load")
    require(TEXT_FN + 18 + struct.unpack_from("<i", image.blob, at + 14)[0] == TEXT, "expected text address")
    text = bytes(image.blob[image.offset(TEXT):image.offset(TEXT) + 13])
    require(text == b"a nonzero u32", "expected text")
    out.append("slot %#x -> %#x; vtable %#x +0x18 -> %#x writes %r" % (SLOT, RMP_INT, EXPECTED, TEXT_FN, text.decode()))
    for name, start, kind, target in (("rmp Cross", RMP_C, "slot", SLOT), ("rmp Isolated", RMP_I, "slot", SLOT),
                                      ("json Cross", JSON, "call", JSON_INT), ("json Isolated", JSON_I, "call", JSON_INT)):
        sites = edges(image, start, kind, target)
        require(sites, name + " reader edge")
        out.append("%s %#x reaches %#x at %s" % (name, start, target, " ".join("%#x" % s for s in sites)))
    rows = run(image, relative)
    out += rows
    accepted = refused = 0
    for (codec, variant, form, n, _), row in zip(vectors(), rows):
        result = row.split(" => ")[1]
        if 1 <= n <= 2**32 - 1:
            want = "ok %s leverage=%d%s" % (variant, n, " raw_usd=7" if variant == "I" else "")
            require(result == want, row)
            accepted += 1
        else:
            # tag 1 is an unsigned, tag 2 a signed "found" value
            require(result in ("refuse found(tag=%d,value=%d) expected=%#x" % (tag, n % 2**64, EXPECTED) for tag in (1, 2)), row)
            refused += 1
    out.append("vectors %d accepted %d refused %d; zero is refused in every form" % (len(rows), accepted, refused))
    detected = 0
    for va in BRANCHES:
        changed = sum(a != b for a, b in zip(rows, run(image, relative, branch_flip(image, va))))
        require(changed, "mutation at %#x not detected" % va)
        out.append("mutation jcc %#x inverted: %d rows change" % (va, changed))
        detected += 1
    out.append("mutations %d/%d detected" % (detected, len(BRANCHES)))
    text = "\n".join(out) + "\n"
    if "--save" in sys.argv:
        (HERE / "offline.log").write_text(text, encoding="utf-8")
        records = {"target_sha256": hashlib.sha256(image.blob).hexdigest(), "decoders": {"rmp": hex(RMP), "json": hex(JSON)},
                   "integer_readers": {"rmp": hex(RMP_INT), "json": hex(JSON_INT)}, "expected_vtable": hex(EXPECTED),
                   "vectors": len(rows), "accepted": accepted, "refused": refused,
                   "mutations": [hex(v) for v in BRANCHES]}
        (HERE / "records.json").write_text(json.dumps(records, indent=1) + "\n", encoding="utf-8")
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
