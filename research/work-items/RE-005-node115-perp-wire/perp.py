"""#115 perpDeploy writers, Star proxy and signing digests."""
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
sys.path.insert(0, str(HERE.parent / "RE-005-node115-order-signing"))
import orders

COUNTS = (0, 1, 2, 3, 4, 5, 15, 16)
KEYS = ("registerAsset", "registerAsset2", "setOracle", "haltTrading", "insertMarginTable",
        "setFeeRecipient", "setMarginTableIds", "setOpenInterestCaps", "setFundingMultipliers",
        "setFundingInterestRates", "setFundingClamps", "setSubDeployers", "setMarginModes",
        "setDeployerFees", "disableDex", "setPerpAnnotation", "migrateDexQuoteToken", "star")
STAR = ("modifyApproval", "modifyBackstopLiquidatorApproval", "setReduceOnly", "cancel",
        "cancelAll", "order", "sendAsset", "setOracle")


def setup(j, star, case):
    b, aux = bytearray(512), []
    b[0] = j
    value = VALUES[(0, 1, 3, 5, 7, 9, 10, 11)[case]]
    count = COUNTS[case]

    def obj(size):
        ptr, data = P+0x10000+4096*len(aux), bytearray(size)
        aux.append((ptr, data))
        return ptr, data

    def word(data, pos, n):
        struct.pack_into("<Q", data, pos, n)

    def text(data, pos, label):
        s = (f"{label}π{case}" if case else "").encode()
        ptr, raw = obj(len(s))
        raw[:] = s
        struct.pack_into("<3Q", data, pos, len(s), ptr, len(s))

    def vector(data, pos, n, stride, ring=False):
        ptr, raw = obj(stride*n)
        head = max(0, n-1) if ring else 0
        if ring:
            struct.pack_into("<4Q", data, pos, n, ptr, head, n)
        else:
            struct.pack_into("<3Q", data, pos, n, ptr, n)
        for i in range(n):
            yield raw, stride*((head+i) % n), i

    def prices(data, pos, n, label):
        for raw, off, i in vector(data, pos, n, 48, True):
            text(raw, off, f"{label}{i}")
            text(raw, off+24, f"price{i}")

    def schema(pos):
        text(b, pos, "full")
        struct.pack_into("<QB20sB", b, pos+24, value, case & 1,
                         bytes(range(case, case+20)), (case >> 1) & 1)

    if j in (0, 1):
        if case in (0, 5):
            word(b, 8, NIL)
        else:
            schema(8)
        text(b, 64, "coin")
        text(b, 88, "oracle")
        struct.pack_into("<IBB", b, 112, value & 0xffffffff, case % (2+j), 255-case)
        text(b, 120, "dex")
        struct.pack_into("<QQ", b, 144, case & 1, VALUES[11-case])
    elif j == 2:
        text(b, 72, "dex")
        prices(b, 8, count, "oracle")
        prices(b, 40, count, "external")
        for raw, off, i in vector(b, 96, count, 32):
            prices(raw, off, i % 3, f"mark{i}-")
    elif j == 3:
        text(b, 8, "coin")
        b[1] = case & 1
    elif j == 4:
        text(b, 8, "dex")
        text(b, 32, "desc")
        for raw, off, i in vector(b, 56, count, 16):
            struct.pack_into("<QB", raw, off, VALUES[i % 12], 255-i)
    elif j == 5:
        text(b, 24, "dex")
        b[1:21] = bytes(range(case, case+20))
    elif j in (6, 7, 12, 13):
        stride = {6:32, 7:40, 12:32, 13:56}[j]
        for raw, off, i in vector(b, 8, count, stride, True):
            text(raw, off, f"coin{i}")
            if j == 6:
                struct.pack_into("<I", raw, off+24, VALUES[i % 12] & 0xffffffff)
            elif j == 7:
                struct.pack_into("<I4xQ", raw, off+24, i & 1, VALUES[i % 12])
            elif j == 12:
                raw[off+24] = i % 3
            else:
                text(raw, off+24, f"scale{i}")
                raw[off+48] = i & 1
    elif j in (8, 9, 10):
        prices(b, 8, count, "coin")
    elif j == 11:
        text(b, 8, "dex")
        for raw, off, i in vector(b, 32, 23 if case == 7 else count, 22):
            raw[off:off+22] = bytes((i & 1, i)) + bytes([i+1])*20
    elif j == 14:
        text(b, 8, "dex")
    elif j == 15:
        if case & 1:
            word(b, 8, NIL)
        else:
            text(b, 8, "display")
        text(b, 32, "coin")
        text(b, 56, "category")
        text(b, 80, "description")
        for raw, off, i in vector(b, 104, count, 24):
            text(raw, off, f"key{i}")
    elif j == 16:
        text(b, 8, "old")
        text(b, 32, "new")
        schema(56)
    elif j == 17:
        text(b, 120, "dex")
        word(b, 8, NIL+star)
        if star != 7:
            b[96:116] = bytes(range(case, case+20))
        if star <= 2:
            b[16] = case & 1
        elif star in (3, 5):
            record, objects = orders.setup(3 if star == 3 else 14, case if case < 6 else case+4)
            pos, size = (16, 25) if star == 3 else (8, 88)
            b[pos:pos+size] = record[:size]
            aux.extend(objects)
        elif star == 4:
            if case == 1:
                word(b, 16, NIL)
            else:
                for raw, off, i in vector(b, 16, count, 4):
                    struct.pack_into("<I", raw, off, VALUES[i % 12] & 0xffffffff)
        elif star == 6:
            text(b, 16, "amount")
            b[40:60] = bytes(range(case+20, case+40))
        elif star == 7:
            prices(b, 16, count, "oracle")
    return b, aux


def probe(image):
    index = 68
    o = signing.Oracle(image)
    arm = next(r for r in signing.rows(HERE.parent/"RE-010-action-serialize-tag-dispatch-115/arms.tsv")
               if int(r["fde_start"], 16) == signing.DISPATCH and int(r["index"]) == index)
    require(int(arm["serializer_call"], 16) == 0x28c5160, "arm")
    selectors, records = [], []

    def targets(start, table, keys):
        end = image.exact_fde(start)[1]
        entries = struct.unpack_from(f"<{len(keys)+1}i", image.blob, image.offset(table))
        require(not start <= table+entries[-1] < end, "neighbor")
        result = []
        for i, key in enumerate(keys):
            addr = table+entries[i]
            require(start <= addr < end, key)
            selectors.append((hex(start), hex(table), i, hex(addr), key))
            result.append(addr)
        return result

    outer = targets(0x28c5160, 0x5fbecc, KEYS)
    proxy = targets(0x28c1180, 0x5fbdd8, STAR[:7])
    image.exact_fde(0x28c5ee0)
    for j, star in [(i, -1) for i in range(17)]+[(17, i) for i in range(8)]:
        for case in range(len(COUNTS)):
            buf, objects = setup(j, star, case)
            compact = o.wire(index, buf, objects, False, False)
            named = o.wire(index, buf, objects, True, False)
            raw = bytes.fromhex(named)
            require(outer[j] in o.rig.m.seen and KEYS[j].encode() in raw, (j, star))
            if star >= 0:
                require(0x28c5ee0 in o.rig.m.seen and STAR[star].encode() in raw, star)
                require((proxy[star] if star < 7 else 0x28c5f85) in o.rig.m.seen, star)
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
            records.append((index, j, star, case, compact, named, *digests))
        print(index, j, star, len(records), flush=True)
    return {"selectors.tsv": ("writer table selector target key", selectors),
            "records.tsv": ("index selector star case compact named direct payload", records)}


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
