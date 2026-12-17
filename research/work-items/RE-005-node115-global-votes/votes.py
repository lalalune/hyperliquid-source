"""Recover #115 compact and named VoteGlobal payloads from native records."""
from pathlib import Path
import hashlib
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-action-signing"))
import verify as signing

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require = signing.require
P = signing.model.HEAP_BASE + 0x100000
NIL = 1 << 63
VALUES = (0, 1, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**63, 2**64-1)
sys.path.insert(0, str(HERE.parent / "RE-005-node115-outcome-wire"))
sys.path.insert(0, str(HERE.parent / "RE-005-node115-reference-actions"))
import outcomes
import records as reference

FLAGS = (2, 6, 7, 8, 11, 12, 29, 43, 49, 67, 73, 77, 82, 83, 89, 93, 94,
         96, 98, 103, 111, 123, 131, 132)
SCALARS = (13, 14, 15, 17, 21, 24, 31, 33, 35, 51, 64, 65, 66, 70, 71, 79, 80, 108, 128)
TEXT = (9, 20, 23, 25, 44, 101, 105, 115, 117, 118)
NAMES = (4, 74, 121)
PAIRS = (39, 40, 41, 120, 122, 129)
COUNTS = (0, 1, 2, 16, 3, 5, 7, 11)


def setup(j, case):
    b, aux = bytearray(512), []
    value = (0, 128, 2**32, 2**64-1, 127, 256, 2**63, 65536)[case % 8]
    count = COUNTS[case % 8]
    flag = case & 1

    def obj(size):
        ptr, data = P+len(aux)*4096, bytearray(size)
        aux.append((ptr, data))
        return ptr, data

    def word(data, pos, n):
        struct.pack_into("<Q", data, pos, n)

    def optional(pos, n, present):
        struct.pack_into("<QQ", b, pos, int(present), n)

    def text(data, pos, label, missing=False):
        if missing:
            word(data, pos, NIL)
            return
        s = (f"{label}π{case}" if case else "").encode()
        ptr, raw = obj(len(s))
        raw[:] = s
        struct.pack_into("<3Q", data, pos, len(s), ptr, len(s))

    def vector(pos, stride, ring=True):
        ptr, raw = obj(stride*count)
        head = max(0, count-1) if ring else 0
        if ring:
            struct.pack_into("<4Q", b, pos, count, ptr, head, count)
        else:
            struct.pack_into("<3Q", b, pos, count, ptr, count)
        for i in range(count):
            yield raw, stride*((head+i) % count), i

    def address(pos, num=case):
        b[pos:pos+20] = bytes(range(num, num+20))

    def setting(data, pos, n):
        struct.pack_into("<QQ", data, pos, n & 1, 17+n)
        text(data, pos+16, f"rate{n}", n%3 == 1)
        struct.pack_into("<3B", data, pos+40, n & 1, (n >> 1) & 1, n % 3)

    if j in FLAGS:
        b[0] = flag
    elif j in SCALARS:
        word(b, 0, value)
    elif j in TEXT or j in NAMES:
        text(b, 0, "text", j in NAMES and case%3 == 1)
    elif j in (38, 60, 99, 133):
        pass
    elif j in (0, 1, 3):
        word(b, 0, value)
        for i, pos in enumerate((8, 24, 40)):
            optional(pos, VALUES[(case+i) % 12], bool(case & (1 << i)))
        for i, label in enumerate(("l", "min", "max", "rate", "util", "Mp", "mp")):
            text(b, 56+24*i, label, (i in (0, 1, 5, 6) and (case+i)%4 == 2))
        word(b, 224, value)
    elif j == 5:
        optional(0, value, flag)
        text(b, 16, "p", flag)
        text(b, 40, "P", case == 2)
        word(b, 64, VALUES[case])
    elif j == 10:
        text(b, 0, "amount", case == 1)
        word(b, 24, value)
        b[32] = case % 4
        address(40)
    elif j == 16:
        for i in range(4):
            optional(16*i, value-i if value else 0, (case+i)%3 == 1)
        for i in range(3):
            word(b, 64+8*i, 0 if not case or case == i else value-i)
    elif j == 18:
        struct.pack_into("<QQ", b, 0, value, VALUES[11-case])
    elif j in (19, 75, 81, 125):
        struct.pack_into("<QB", b, 0, value, flag)
    elif j in (22, 27, 28, 32, 34):
        for data, pos, i in vector(0, 32):
            text(data, pos, f"key{i}")
            n = VALUES[i % 12]
            if j == 22:
                word(data, pos+24, n)
            elif j == 27:
                struct.pack_into("<I", data, pos+24, n & 0xffffffff)
            else:
                data[pos+24] = (255-i) if j == 28 else i & 1
    elif j == 26:
        text(b, 0, "table")
        for data, pos, i in vector(24, 16, False):
            struct.pack_into("<QB", data, pos, VALUES[i % 12], 255-i)
    elif j == 30:
        if count:
            ptr, leaf = obj(56)
            n = min(count, 11)
            struct.pack_into("<3Q", b, 0, ptr, 0, n)
            struct.pack_into("<H", leaf, 54, n)
            for i in range(n):
                struct.pack_into("<I", leaf, 8+i*4, reference.VALUES[i])
    elif j in (36, 37, 112):
        width = 32 if j == 36 else 20
        for data, pos, i in vector(0, width+1):
            data[pos:pos+width] = bytes([i+1])*width
            data[pos+width] = i & 1
    elif j in PAIRS:
        for data, pos, i in vector(0, 48):
            text(data, pos, f"key{i}")
            text(data, pos+24, f"val{i}", j >= 120 and i%2 == 1)
    elif j == 42:
        for data, pos, i in vector(0, 8, False):
            word(data, pos, VALUES[i % 12])
    elif j in (45, 47, 48, 57, 68, 76):
        b[0] = flag
        address(1)
    elif j == 46:
        struct.pack_into("<II", b, 0, flag, value & 0xffffffff)
        address(8)
    elif j in (50, 106):
        tag = case % (3 if j == 50 else 4)
        struct.pack_into("<5Q", b, 0, tag, value, case*11, case*22, case*33)
        if j == 50:
            b[40] = (case//3) % 3
        else:
            word(b, 40, case*44)
    elif j == 52:
        optional(0, value, flag)
        optional(16, VALUES[case], case >= 2)
        text(b, 32, "name", case == 1)
        text(b, 56, "desc", case == 2)
        address(80)
        struct.pack_into("<4B", b, 100, flag, case >> 1 & 1, case >> 2 & 1, case % 3)
    elif j == 53:
        struct.pack_into("<IB", b, 0, value & 0xffffffff, flag)
    elif j == 54:
        text(b, 0, "coin")
        text(b, 24, "px")
        struct.pack_into("<IBB", b, 48, value & 0xffffffff, case % 3, 255-case)
    elif j in (55, 72):
        optional(0, value, flag)
        text(b, 16, "coin")
        if j == 55:
            address(40)
    elif j == 56:
        for k in range(2):
            for data, pos, i in vector(24*k, 20, False):
                data[pos:pos+20] = bytes([10*k+i+1])*20
        word(b, 48, value)
    elif j == 58:
        struct.pack_into("<QQ", b, 0, value if flag else 0, value if case >= 2 else 0)
    elif j == 59:
        b, aux = reference.setup(17, (0, 1, 8, 9, 14, 21, 23, 24)[case])
        address(104)
    elif j in (61, 127):
        optional(0, value, flag)
    elif j == 62:
        text(b, 0, "d")
        text(b, 24, "m")
        word(b, 48, value)
    elif j == 63:
        address(0)
    elif j == 69:
        struct.pack_into("<B4B", b, 0, flag, 192, 0, 2, case)
    elif j == 78:
        b[0] = value & 255
    elif j in (84, 85, 86, 87, 88):
        text(b, 0, "d", flag)
        word(b, 24, value)
        if j == 84:
            word(b, 32, VALUES[case])
    elif j in (90, 91):
        for data, pos, i in vector(0, 16):
            struct.pack_into("<QB", data, pos, VALUES[i % 12], i & 1)
    elif j == 92:
        struct.pack_into("<QBB", b, 0, value, 255-case, flag)
    elif j == 95:
        if case in (0, 3):
            for data, pos, i in vector(0, 32):
                struct.pack_into("<20s4xQ", data, pos, bytes([i+1])*20, VALUES[i % 12])
        else:
            word(b, 0, NIL+case)
            if case == 1:
                address(8)
            else:
                b[8] = 1
    elif j == 100:
        optional(0, value, flag)
        text(b, 16, "h", case == 1)
        text(b, 40, "s", case == 2)
        b[64] = case % 3
    elif j == 102:
        b[0] = case % 3
    elif j in (104, 114):
        if j == 114 and case == 19:
            word(b, 0, NIL+20)
        elif j == 114 and case >= 13:
            b, aux = outcomes.setup(21, (0, 1, 2, 3, 4, 6)[case-13], -1, 3)
        else:
            b, aux = outcomes.setup(21, 5, case, 2)
    elif j == 107:
        optional(0, value, flag)
        for i, key in enumerate(("d", "D", "r", "w", "b", "A")):
            text(b, 16+24*i, key, case != 0 and (case+i)%3 == 1)
        b[160:162] = bytes([flag, int(case >= 2)])
    elif j == 109:
        setting(b, 0, case)
        for data, pos, i in vector(48, 72):
            text(data, pos, f"asset{i}")
            setting(data, pos+24, i)
        for data, pos, i in vector(80, 56):
            data[pos] = i % 2
            setting(data, pos+8, i)
    elif j == 110:
        for i in range(7):
            optional(16*i, VALUES[(case+i)%12], case != 0 and (case+i)%3 != 0)
        b[112] = flag
    elif j == 113:
        text(b, 0, "q")
        text(b, 24, "i")
        b[48] = case % 4
    elif j == 116:
        text(b, 0, "g", flag)
        text(b, 24, "v", case == 2)
    elif j == 119:
        struct.pack_into("<3Q", b, 0, flag, value, VALUES[case])
    elif j in (124, 126):
        struct.pack_into("<2Q", b, 0, case % 4, value)
    elif j == 130:
        struct.pack_into("<2Q", b, 0, value, VALUES[case])
    else:
        raise ValueError(j)
    return b, aux


def probe(image):
    o = signing.Oracle(image)
    prev = list(signing.rows(HERE.parent/"RE-005-node115-action-named-wire/votes.tsv"))
    require([int(row["word"]) for row in prev] == [w for w in range(134) if w != 97], "words")

    def targets(start, table, n):
        end = image.exact_fde(start)[1]
        offsets = struct.unpack_from(f"<{n}i", image.blob, image.offset(table))
        require(all(start <= table+off < end for off in offsets), "selector")
        return [table+off for off in offsets]

    primary = targets(0x28ebdf0, 0x5fc954, 114)
    child = targets(0x28e3f50, 0x5fc454, 18)
    selectors, records = [], []
    for row in prev:
        word = int(row["word"])
        main = int(row["index"])
        sub = int(row["child"]) if main == 77 else None
        selectors.append((word, main, hex(primary[main]), row["name"], row["child"],
                          hex(child[sub]) if sub is not None else "-", row["subname"]))
        cases = {0:8, 1:8, 3:8, 50:8, 52:8, 59:8, 95:7, 104:13, 114:20}.get(word, 4)
        if word in (38, 60, 99, 133):
            cases = 1
        for case in range(cases):
            index = word-0x86
            buf, objects = setup(word, case)
            compact = o.wire(index, buf, objects, False, False)
            named = o.wire(index, buf, objects, True, False)
            raw = bytes.fromhex(named)
            require(primary[main] in o.rig.m.seen, (word, case, "primary"))
            prefix = b"\x82\xa4type\xb0VoteGlobalAction" + bytes([0xa0+len(row["name"])]) + row["name"].encode()
            if sub is not None:
                require(child[sub] in o.rig.m.seen, (word, case, "child"))
                prefix += b"\x81"+bytes([0xa0+len(row["subname"])])+row["subname"].encode()
            require(raw.startswith(prefix) and bytes.fromhex(compact).startswith(prefix), (word, case))
            for mode, expected in ((False, compact), (True, named)):
                require(o.wire(index, buf, objects, mode, True) == expected, ("data", index, case))
            digests = []
            for multi in (False, True):
                status, calls = o.dispatch(index, buf, objects, 3, multi, 0)
                require(status == 0x1a2 and len(calls) == 1, ("guard", index, case, multi))
                prefix = b""
                if multi:
                    prefix = b"\x93" + b"".join(b"\xd9\x2a0x"+bytes(range(b, b+20)).hex().encode()
                                                for b in (21, 41))
                preimage = prefix + bytes.fromhex(named) + struct.pack(">QB", signing.NONCE, 0)
                require(o.rig.updates[0] == preimage, ("preimage", index, case, multi))
                digests.append(calls[0])
            records.append((word, case, compact, named, *digests))
        print(word, row["name"], row["subname"], len(records), flush=True)
    print("Distinct compact and named", sum(r[2] != r[3] for r in records))
    return {"selectors.tsv": ("word index target key child child_target child_key", selectors),
            "records.tsv": ("word case compact named direct payload", records)}


def main():
    print(HERE.name, TARGET, flush=True)
    output = probe(signing.model.load_image(expected=TARGET))
    for filename, (names, rows) in output.items():
        raw = signing.table(names, rows)
        file = HERE / filename
        if sys.argv[1:] == ["--write"]:
            file.write_text(raw)
        require(file.read_text() == raw, filename)
        print(filename, len(rows), hashlib.sha256(raw.encode()).hexdigest())


if __name__ == "__main__":
    main()
