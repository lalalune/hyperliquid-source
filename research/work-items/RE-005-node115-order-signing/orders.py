"""Seven nested order bodies at #115's Action writers and recovery boundary."""
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-action-signing"))
import verify as signing

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require = signing.require
# Keep all vector and string storage clear of the model allocator.
P = signing.model.HEAP_BASE + 0x100000
NIL = 1 << 63
AMOUNTS = (0, 1, 10, 100, 123000, 10000000, 100000000, 100000002, 21890123456,
           2**32-1, 2**32, 2**63-1)
VALUES = (0, 1, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**63, 2**64-1)
COUNTS = (0, 1, 2, 1, 2, 1, 3, 1, 1, 2, 15, 16)
ARMS = {2: 0x2d3bfc0, 3: 0x25e58e0, 4: 0x25e2390, 12: 0x291dcc0,
        14: 0x2d432b0, 36: 0x28bd780, 89: 0x2916310}
STRIDES = {2: 80, 3: 16, 4: 20, 14: 56}


def amount(i):
    return AMOUNTS[i % len(AMOUNTS)]


def scalar(i):
    return VALUES[i % len(VALUES)]


def client(i):
    return bytes(range(i, i + 16))


def put_order(buf, offset, n):
    if n % 9 < 4:
        struct.pack_into("<QBB", buf, offset, amount(n+5), (n >> 1) & 1, n & 1)
    else:
        buf[offset] = n % 9 - 4
        buf[offset + 9] = 2
    struct.pack_into("<QQIB16sBB", buf, offset+16, amount(n), amount(n+1),
                     scalar(n+2) & 0xffffffff, n & 1, client(n), (n >> 1) & 1, (n >> 2) & 1)


def modify(buf, offset, n):
    if n & 1:
        buf[offset:offset+17] = b"\1" + client(n+1)
    else:
        struct.pack_into("<Q", buf, offset+8, scalar(n+3))
    put_order(buf, offset+24, n)


def setup(index, case):
    buf, objects = bytearray(512), []

    def string(offset, text):
        if text is None:
            struct.pack_into("<Q", buf, offset, NIL)
            return
        ptr = P + 0x2000 + offset * 64
        raw = text.encode()
        objects.append((ptr, raw))
        struct.pack_into("<3Q", buf, offset, len(raw), ptr, len(raw))

    if index in STRIDES:
        count = COUNTS[case]
        stride = STRIDES[index]
        vector = bytearray(stride * count)
        for i in range(count):
            j, n = stride * i, case+i
            if index == 3:
                struct.pack_into("<QI", vector, j, scalar(n), scalar(n+4) & 0xffffffff)
            elif index == 4:
                struct.pack_into("<16sI", vector, j, client(n), scalar(n+4) & 0xffffffff)
            elif index == 2:
                modify(vector, j, n)
            else:
                put_order(vector, j, n)
        struct.pack_into("<3Q", buf, 0, count, P, count)
        objects.append((P, vector))
        if index != 14:
            buf[24] = case & 1
        else:
            struct.pack_into("<II", buf, 80, case % 4, scalar(case+1) & 0xffffffff)
            if case % 3 == 0:
                struct.pack_into("<Q", buf, 24, NIL)
            else:
                size = 0 if case % 3 == 1 else 2
                shares = b"".join(struct.pack("<Q20s4x", scalar(case+i), bytes([i+1])*20)
                                  for i in range(size))
                struct.pack_into("<4Q20s", buf, 24, size, P+0x1000, size,
                                 scalar(case), bytes(range(case, case+20)))
                objects.append((P+0x1000, shares))
    elif index == 12:
        modify(buf, 0, case)
        buf[80] = (case >> 1) & 1
    elif index == 36:
        if case % 5 == 4:
            struct.pack_into("<Q", buf, 0, NIL + 1)
        else:
            string(0, None if case % 5 < 2 else f"trigger{case}")
            buf[24] = case & 1
            string(32, None if case % 5 in (0, 2) else f"size{case}")
        struct.pack_into("<QQIBBB", buf, 56, amount(case), scalar(case+1),
                         scalar(case+2) & 0xffffffff, case & 1, (case >> 1) & 1, (case >> 2) & 1)
    elif index == 89:
        struct.pack_into("<I", buf, 0, case & 1)
        string(8, "3.25" if case else "")
        string(32, f"sz{case}")
        string(56, (f"px{case}" if case else "") if case % 3 != 1 else None)
        struct.pack_into("<IBB", buf, 80, scalar(case) & 0xffffffff, (case >> 1) & 1,
                         (case >> 2) & 1)
    return buf, objects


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
        for case in range(12):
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
            "orders.tsv": ("index case compact named direct payload", records)}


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
