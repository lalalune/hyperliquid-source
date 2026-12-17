"""Nested #115 liquidation requests, validator profiles and reference updates."""
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-action-signing"))
import verify as signing

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require = signing.require
P = signing.model.HEAP_BASE + 0x100000
NIL = 1 << 63
ARMS = {10: 0x25e5fe0, 17: 0x28bfa80, 24: 0x2769fd0, 25: 0x27680c0}
VALUES = (0, 1, 127, 128, 255, 256, 65535, 65536, 2**31, 2**32-2, 2**32-1)
COUNTS = (0, 1, 2, 3, 15, 16, 4, 0, 1, 2, 5, 16)


def setup(index, case):
    buf, aux = bytearray(512), []

    def text(obj, offset, value):
        if value is None:
            struct.pack_into("<Q", obj, offset, NIL)
            return
        data = value.encode()
        ptr = P+0x20000+len(aux)*128
        struct.pack_into("<3Q", obj, offset, len(data), ptr, len(data))
        aux.append((ptr, data))

    def vector(offset, size, base, plain, fill):
        # For the ring path, split logical order across the end of storage.
        head = 0 if plain or not size else size-1
        raw = bytearray(size*48)
        for logical in range(size):
            fill(raw, 48*((head+logical) % size), logical)
        aux.append((base, raw))
        if plain:
            struct.pack_into("<3Q", buf, offset, size, base, size)
        else:
            struct.pack_into("<4Q", buf, offset, size, base, head, size)

    if index == 10:
        buf[32:72] = bytes(range(case, case+40))
        if case < 11:
            struct.pack_into("<QI", buf, 0, NIL+2, VALUES[case])
        elif case == 11:
            struct.pack_into("<Q", buf, 0, NIL+1)
        else:
            def liquidator(raw, offset, i):
                leaf, size = bytearray(56), (i+case) % 12
                addr = P+0x10000+i*128
                struct.pack_into("<20s4x3Q", raw, offset, bytes([i+1])*20, addr if size else 0, 0, size)
                struct.pack_into("<H", leaf, 0x36, size)
                for j, asset in enumerate(VALUES[:size]):
                    struct.pack_into("<I", leaf, 8+j*4, asset)
                aux.append((addr, leaf))
            vector(0, COUNTS[case-12], P, False, liquidator)
    elif index == 17:
        if case < 8:
            text(buf, 0, f"v{case}" if case else "")
            text(buf, 24, f"descπ{case}")
            struct.pack_into("<Q4B20sB", buf, 48, 2**64-1-case, 192, 0, 2, case,
                             bytes(range(case, case+20)), case & 1)
            struct.pack_into("<QB", buf, 88, VALUES[case], (case >> 1) & 1)
        elif case == 8:
            struct.pack_into("<Q", buf, 0, NIL+1)
        else:
            n = case-9
            struct.pack_into("<3Q", buf, 0, NIL, n & 1, 2**64-1-n)
            text(buf, 24, None if n & 2 else ("vπ" if n else ""))
            text(buf, 48, None if n & 4 else f"d{n}")
            struct.pack_into("<6B", buf, 72, (n >> 1) & 1, 192, 0, 2, n, n & 1)
            struct.pack_into("<B20sB", buf, 78, (n >> 2) & 1, bytes(range(n, n+20)), n % 3)
    else:
        def price(raw, pos, i):
            text(raw, pos, f"token-{i}")
            text(raw, pos+24, f"value-{case}-{i}")

        def external(raw, pos, i):
            text(raw, pos, f"ext-{i}")
            text(raw, pos+24, f"price-{case}-{i}")

        second = 32 if index == 24 else 24
        vector(0, COUNTS[case], P, index == 25, price)
        vector(second, COUNTS[(case+1) % 12], P+0x1000, False, external)
        text(buf, second+32, None if case & 1 else (f"u{case}" if case else ""))
        text(buf, second+56, None if case & 2 else f"n{case}")
    return buf, aux


def probe(image):
    o = signing.Oracle(image)
    arms = [r for r in signing.rows(HERE.parent/"RE-010-action-serialize-tag-dispatch-115/arms.tsv")
            if int(r["fde_start"], 16) == signing.DISPATCH]
    records, callees = [], []
    for index, start in ARMS.items():
        arm = arms[index]
        require(int(arm["index"]) == index and int(arm["serializer_call"], 16) == start, "arm")
        end = image.exact_fde(start)[1]
        callees.append((index, arm["wire_name"], arm["arm"], hex(start), hex(end)))
        for case in range({10:24, 17:25}.get(index, 12)):
            buf, objects = setup(index, case)
            compact = o.wire(index, buf, objects, False, False)
            named = o.wire(index, buf, objects, True, False)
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
            records.append((index, case, compact, named, *digests))
        print(index, arm["wire_name"], len(records), flush=True)
    return {"arms.tsv": ("index name arm start end", callees),
            "records.tsv": ("index case compact named direct payload", records)}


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
