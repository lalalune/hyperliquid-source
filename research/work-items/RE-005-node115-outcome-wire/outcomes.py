"""#115 outcome operations on deploy and validator vote paths."""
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
COUNTS = (0, 1, 2, 3, 7, 11, 15, 16)
VOTES = "DQCPGOE"
OPERATIONS = (
    "registerTokensAndStandaloneOutcome", "registerTokensAndQuestion",
    "settleOutcome", "settleQuestion2", "changeOutcomeDescription",
    "registerAndAssociateNamedOutcome", "changeQuestionDescription",
    "registerTemplate", "registerTemplateGroup", "registerStandaloneOutcomeFromTemplate",
    "registerQuestionFromTemplate", "registerAndAssociateNamedOutcomeFromTemplate",
    "setSubDeployers",
)


def setup(index, vote, operation, case):
    b, aux = bytearray(512), []
    value = VALUES[(0, 1, 3, 5, 7, 9, 10, 11)[case]]
    count = COUNTS[case]

    def obj(size):
        ptr, data = P+4096*len(aux), bytearray(size)
        aux.append((ptr, data))
        return ptr, data

    def word(data, pos, n):
        struct.pack_into("<Q", data, pos, n)

    def text(data, pos, label):
        s = (f"{label}π{case}" if case else "").encode()
        ptr, raw = obj(len(s))
        raw[:] = s
        struct.pack_into("<3Q", data, pos, len(s), ptr, len(s))

    def strings(data, pos, labels):
        for k, label in enumerate(labels):
            text(data, pos+k*24, label)

    def vector(data, pos, n, stride, ring=False):
        ptr, raw = obj(stride*n)
        head = max(0, n-1) if ring else 0
        if ring:
            struct.pack_into("<4Q", data, pos, n, ptr, head, n)
        else:
            struct.pack_into("<3Q", data, pos, n, ptr, n)
        for i in range(n):
            yield raw, stride*((head+i) % n), i

    def settlement(data, pos, number):
        strings(data, pos, ("fraction", "details", "name", "desc", "yes", "no"))
        word(data, pos+144, number)

    def template(data, pos, k, role, size):
        strings(data, pos, (f"id{k}", f"name{k}", f"desc{k}"))
        for raw, off, i in vector(data, pos+72, size, 32, True):
            text(raw, off, f"kw{i}")
            raw[off+24] = i % 7
        if role == 0:
            strings(data, pos+104, ("yes", "no"))
        else:
            word(data, pos+104, NIL+role-1)
            if role == 2:
                text(data, pos+112, "id0")

    def instance(data, pos, k, fee, size):
        text(data, pos, f"id{k}")
        if fee:
            text(data, pos+24, "fee")
        for raw, off, i in vector(data, pos+(48 if fee else 24), size, 48, True):
            strings(raw, off, (f"kw{i}", f"val{i}"))

    if index == 21 and vote != 5:
        word(b, 0, NIL+13+vote)
        if vote in (0, 2, 3, 4):
            text(b, 8, VOTES[vote])
        if vote in (3, 4):
            b[32] = case & 1
        elif vote == 2:
            b[32:52] = bytes(range(case, case+20))
        elif vote == 1:
            b[8] = case & 1
            b[9:29] = bytes(range(case, case+20))
        elif vote == 6:
            word(b, 8, value)
            b[16:96] = bytes(range(case, case+80))
        return b, aux

    p = 24 if index == 90 else 0
    if p:
        text(b, 0, "venue")
    if operation != 8:
        word(b, p, NIL+operation)
    if operation in (0, 1, 5):
        labels = ("name", "desc", "yes", "no") if operation != 1 else ("q", "desc", "fb", "fbdesc")
        strings(b, p+8, labels)
        word(b, p+(128 if operation == 1 else 104), value)
        if operation == 1:
            for raw, off, i in vector(b, p+104, count, 48):
                strings(raw, off, (f"name{i}", f"desc{i}"))
        if operation == 5:
            word(b, p+112, VALUES[11-case])
    elif operation == 2:
        settlement(b, p+8, value)
    elif operation == 3:
        strings(b, p+8, ("q", "desc"))
        word(b, p+56, value)
        if count:
            ptr, leaf = obj(0x698)
            n = min(count, 11)
            struct.pack_into("<3Q", b, p+64, ptr, 0, n)
            struct.pack_into("<H", leaf, 0x692, n)
            for i in range(n):
                settlement(leaf, 8+i*152, VALUES[i])
    elif operation in (4, 6):
        text(b, p+8, "desc")
        word(b, p+32, value)
    elif operation == 7:
        template(b, p+8, 0, case % 3, count)
    elif operation == 8:
        template(b, p, 0, 1, count)
        for raw, off, i in vector(b, p+152, count, 152):
            template(raw, off, i+1, 2, i % 3)
    elif operation in (9, 10):
        instance(b, p+8, 0, True, count)
        if operation == 10:
            for raw, off, i in vector(b, p+88, count, 56):
                instance(raw, off, i+1, False, i % 3)
    elif operation == 11:
        instance(b, p+8, 1, False, count)
        word(b, p+64, value)
    elif operation == 12:
        for raw, off, i in vector(b, p+8, count, 22):
            raw[off:off+22] = bytes((i & 1, i % 5)) + bytes([i+1])*20
    return b, aux


def probe(image):
    o = signing.Oracle(image)
    arms = [r for r in signing.rows(HERE.parent/"RE-010-action-serialize-tag-dispatch-115/arms.tsv")
            if int(r["fde_start"], 16) == signing.DISPATCH]
    for index, start in ((21, 0x2912e50), (90, 0x2900770)):
        require(int(arms[index]["index"]) == index and
                int(arms[index]["serializer_call"], 16) == start, "arm")
        image.exact_fde(start)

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

    votes = targets(0x2912e50, 0x5fd4a0, VOTES)
    ops = targets(0x2902a60, 0x5fd2b0, OPERATIONS)
    tests = [(21, i, -1) for i in range(7) if i != 5]
    tests.extend((i, 5 if i == 21 else -1, j) for j in range(13) for i in (21, 90))
    for index, vote, operation in tests:
        for case in range(len(COUNTS)):
            buf, objects = setup(index, vote, operation, case)
            compact = o.wire(index, buf, objects, False, False)
            named = o.wire(index, buf, objects, True, False)
            raw = bytes.fromhex(named)
            if index == 21:
                require(votes[vote] in o.rig.m.seen and
                        raw.startswith(b"\x82\xa4type\xafvalidatorL1Vote\xa1"+VOTES[vote].encode()), vote)
            if operation >= 0:
                require(ops[operation] in o.rig.m.seen and OPERATIONS[operation].encode() in raw,
                        (index, operation))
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
            records.append((index, vote, operation, case, compact, named, *digests))
        print(index, vote, operation, len(records), flush=True)
    return {"selectors.tsv": ("writer table selector target key", selectors),
            "records.tsv": ("index vote operation case compact named direct payload", records)}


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
