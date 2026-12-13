"""Record complete #115 signing bodies and the digest at each recovery call."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-005-node115-action-signing"))
import verify as signing

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require = signing.require


def setup(index, variant, user, specs, case):
    if user:
        name = {"ApproveAgent3": "ApproveAgent", "Withdraw3": "Withdraw"}.get(variant, variant)
        _, cid, fields = specs[name, False]
        return signing.record(cid, fields, case)
    buf = bytearray(512)
    objects = []
    if index == 81:
        struct.pack_into("<Q", buf, 144, signing.NONCE)
    if index == 52:
        ptr = signing.STR
        struct.pack_into("<4Q", buf, 0, case, ptr+256, case, ptr)
        buf[32:72] = bytes(range(21, 61))
        buf[72:104] = signing.CHAIN_ID
        sig = bytes(range(64)) + bytes([27]) + bytes(7)
        objects = [(ptr, struct.pack("<Q", 0x86)), (ptr+256, sig*case)]
    return buf, objects


def invoke(oracle, index, variant, user, specs, case):
    # The 20th index corresponds to the dataful VoteGlobal niche, whose
    # inner discriminant is the first native word. Use inner variant zero.
    tag = 0 if index == 20 else 0x86+index
    selector = case % 4
    flags = 0 if user or case == 0 else 10
    buf, objects = setup(index, variant, user, specs, case)
    wire = bytes.fromhex(oracle.wire(tag-0x86, buf, objects, True, False))
    digests = []
    for payload in (False, True):
        state, calls = oracle.dispatch(tag-0x86, buf, objects, selector, payload, flags)
        require(state == 0x1a2 and len(calls) == 1, f"recovery {index}")
        digests.append(calls[0])
        if user:
            continue
        base = wire
        if payload:
            prefix = b"\x93" + b"".join(b"\xd9\x2a0x"+bytes(range(i, i+20)).hex().encode()
                                      for i in (21, 41))
            base = prefix + base
        elif index == 52:
            require(wire.startswith(b"\x84\xa4type\xa8multiSig"), "outer tag")
            base = b"\x83" + wire[15:]
        suffix = struct.pack(">QB", signing.NONCE, 1 if flags else 0)
        if flags:
            suffix += bytes([3])*20 + struct.pack(">BQ", 0, 123)
        require(oracle.rig.updates[0] == base+suffix, f"preimage {index} {case} {payload}")
    return (index, hex(tag), case, flags, wire.hex(), *digests)


def votes(oracle, image):
    tables = [(0x28ebdf0, 0x5fc954, 114), (0x28e7450, 0x5fc5c4, 114), (0x28e3f50, 0x5fc454, 18)]
    for start, base, count in tables:
        _, end = image.exact_fde(start)
        offsets = struct.unpack_from(f"<{count}i", image.blob, image.offset(base))
        require(all(start <= base+d < end for d in offsets), "relative entry")
        print("Vote FDE", hex(start), hex(end), "table", hex(base), count)

    def key(data, at):
        n = data[at]-0xa0
        require(1 <= n <= 3, "short key")
        return data[at+1:at+1+n].decode(), at+1+n

    seen, nested = {}, {}
    for word in range(134):
        # 97 - 20 selects DD, but this same word then selects 95 from
        # the 18-way child. Retain the earlier failed synthetic attempt.
        if word == 97:
            continue
        index = word-20 if word >= 20 else 77
        child = (word-2 if word >= 2 else 1) if index == 77 else None
        shift = word-0x86
        data = bytes.fromhex(oracle.wire(shift, bytes(512), [], True, False))
        prefix = b"\x82\xa4type\xb0VoteGlobalAction"
        require(data.startswith(prefix), "vote type")
        label, cursor = key(data, len(prefix))
        require(seen.setdefault(index, label) == label, "ambiguous label")
        sublabel = "-"
        if child is not None:
            require(data[cursor] == 0x81, "DD map")
            sublabel, _ = key(data, cursor+1)
            require(nested.setdefault(child, sublabel) == sublabel, "ambiguous child")
        digests = []
        for payload in (False, True):
            status, calls = oracle.dispatch(shift, bytes(512), [], 3, payload, 0)
            require(status == 0x1a2 and len(calls) == 1, "vote recovery")
            expected = data + struct.pack(">QB", signing.NONCE, 0)
            if payload:
                expected = b"\x93" + b"".join(b"\xd9\x2a0x"+bytes(range(i, i+20)).hex().encode()
                                               for i in (21, 41)) + expected
            require(oracle.rig.updates[0] == expected, "vote preimage")
            digests.append(calls[0])
        yield word, index, label, child if child is not None else "-", sublabel, data.hex(), *digests
    require(len(set(seen.values())) == 114 and len(set(nested.values())) == 18, "distinct wire names")
    print("PASS 133 native vote words, 114 names, 18 DD names, 266 preimages and recovery calls")


def main():
    image = signing.model.load_image(expected=TARGET)
    print(HERE.name, TARGET)
    specs, oracle = signing.layouts(), signing.Oracle(image)
    arms = signing.rows(HERE.parent / "RE-010-action-serialize-tag-dispatch-115/arms.tsv")
    arms = [r for r in arms if int(r["fde_start"], 16) == signing.DISPATCH]
    routes = list(signing.routes(image))
    require(len(arms) == len(routes) == 92, "table length")
    records = []
    for index, (arm, route) in enumerate(zip(arms, routes)):
        require(int(arm["index"]) == route[0] == index, "index")
        user = route[3] == "User"
        for case in range(5) if user else (0, 3):
            result = invoke(oracle, index, arm["rust_variant"], user, specs, case)
            wire = bytes.fromhex(result[4])
            require(wire[1:6] == b"\xa4type" and arm["wire_name"].encode() in wire[:64], "wire name")
            records.append(result)
    content = signing.table("index tag case flags wire standalone payload", records)
    path = HERE / "named.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(content)
    require(path.read_text() == content, path.name)
    print("PASS", len(records), "named bodies,", len(records)*2, "digest calls")
    print("92 serializer arms, 2 x 92 recovery routes, 288 L1 or outer preimages")
    content = signing.table("word index name child subname wire standalone payload", votes(oracle, image))
    path = HERE / "votes.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(content)
    require(path.read_text() == content, path.name)


if __name__ == "__main__":
    main()
