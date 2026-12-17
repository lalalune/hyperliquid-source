"""All 16 #115 spotDeploy writer selectors and the two signing contexts."""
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
SIGNED = (-128, -127, -33, -32, -1, 0, 1, 2, 15, 32, 126, 127)
COUNTS = (0, 1, 2, 3, 0, 2, 1, 1, 15, 16, 2, 1)


def setup(j, case):
    b, aux = bytearray(512), []
    count, value = COUNTS[case], VALUES[case]

    def text(obj, pos, data):
        if data is None:
            struct.pack_into("<Q", obj, pos, NIL)
            return
        raw = data.encode()
        ptr = P + len(aux)*128
        struct.pack_into("<3Q", obj, pos, len(raw), ptr, len(raw))
        aux.append((ptr, raw))

    def vector(pos, stride):
        ptr = P + 0x10000 + 1024 * pos
        vec = bytearray(count*stride)
        struct.pack_into("<3Q", b, pos, count, ptr, count)
        aux.append((ptr, vec))
        return vec

    def word(pos, number):
        struct.pack_into("<Q", b, pos, number)

    if j != 8:
        word(0, NIL+j)
    if j in (0, 1):
        text(b, 8, f"name{case}")
        b[32:34] = bytes([value & 255, 255-case])
        if j == 1:
            text(b, 40, None if case & 1 else (f"fullπ{case}" if case else ""))
            word(64, value)
    elif j == 2:
        word(80, value)
        users, tokens = vector(8, 48), vector(32, 32)
        if case % 3 == 1:
            word(56, NIL)
            blacklist = None
        else:
            blacklist = vector(56, 21)
        for i in range(count):
            users[48*i:48*i+20] = bytes([i+1])*20
            text(users, 48*i+24, f"u{i}")
            struct.pack_into("<Q", tokens, i*32, VALUES[i % 12])
            text(tokens, 32*i+8, f"t{i}")
            if blacklist is not None:
                blacklist[21*i:21*i+21] = bytes([100+i])*20 + bytes([i & 1])
    elif j in (3, 7, 9, 10):
        text(b, 8, f"vπ{case}" if case else "")
        if j != 10:
            word(32, value)
        if j == 3:
            b[40] = case & 1
    elif j == 4:
        word(8, value)
        word(16, VALUES[11-case])
    elif j == 5:
        word(8, case & 1)
        word(16, VALUES[(case+3) % 12])
        text(b, 24, f"px{case}")
        text(b, 48, f"sz{case}")
        word(72, value)
        word(80, VALUES[11-case])
    elif j == 8:
        text(b, 0, f"category{case}")
        text(b, 24, f"description{case}")
        keywords = vector(48, 24)
        for i in range(count):
            text(keywords, i*24, f"key{i}")
        text(b, 72, None if case & 1 else f"display{case}")
        word(96, value)
    else:
        word(8, value)
        if j in (6, 12):
            b[16:36] = bytes(range(case, case+20))
            b[36] = SIGNED[case] & 255 if j == 6 else case & 1
    return b, aux


def probe(image):
    o = signing.Oracle(image)
    arm = next(r for r in signing.rows(HERE.parent/"RE-010-action-serialize-tag-dispatch-115/arms.tsv")
               if int(r["fde_start"], 16) == signing.DISPATCH and int(r["index"]) == 27)
    start = int(arm["serializer_call"], 16)
    require(start == 0x28c66b0, "arm")
    _, end = image.exact_fde(start)
    table = 0x5fbf14
    offsets = struct.unpack_from("<17i", image.blob, image.offset(table))
    require(not start <= table+offsets[-1] < end, "neighbor")
    records, selectors = [], []
    for j, offset in enumerate(offsets[:-1]):
        target = table+offset
        require(start <= target < end, "selector")
        for case in range(12):
            buf, objects = setup(j, case)
            compact = o.wire(27, buf, objects, False, False)
            named = o.wire(27, buf, objects, True, False)
            data = bytes.fromhex(named)
            require(data.startswith(b"\x82\xa4type\xaaspotDeploy"), "outer map")
            length = data[17]-0xa0
            require(1 <= length <= 31, ("key length", j))
            key = data[18:18+length].decode()
            if case == 0:
                selectors.append((j, hex(target), key))
            require(key == selectors[j][2] and target in o.rig.m.seen, ("selector", j))
            for mode, expected in ((False, compact), (True, named)):
                require(o.wire(27, buf, objects, mode, True) == expected, ("data", j, case))
            digests = []
            for multi in (False, True):
                status, calls = o.dispatch(27, buf, objects, 3, multi, 0)
                require(status == 0x1a2 and len(calls) == 1, ("guard", j, case, multi))
                prefix = b""
                if multi:
                    prefix = b"\x93" + b"".join(b"\xd9\x2a0x"+bytes(range(b, b+20)).hex().encode()
                                                for b in (21, 41))
                preimage = prefix + data + struct.pack(">QB", signing.NONCE, 0)
                require(o.rig.updates[0] == preimage, ("preimage", j, case, multi))
                digests.append(calls[0])
            records.append((j, case, compact, named, *digests))
        print(j, key, len(records), flush=True)
    return {"selectors.tsv": ("selector target key", selectors),
            "actions.tsv": ("selector case compact named direct payload", records)}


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
