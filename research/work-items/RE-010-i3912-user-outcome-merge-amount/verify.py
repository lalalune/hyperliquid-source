"""Replay #115 arm 79 through the serializer and both signing paths."""
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-005-node115-validator-wire")))
import validators as v

require = v.require
signing = v.signing
IDS = (0, 127, 128, 2**64 - 1)
AMOUNTS = (None, b"", b"0", "1.25π".encode())
ARMS = ((0x28fbed0, 0x28fc350), (0x28fbd2a, 0x28fc08e))


def replay(oracle, case, unused):
    ident = IDS[case // 8]
    op = (case // 4) % 2
    amount = AMOUNTS[case % 4]
    arm, writer = ARMS[op]
    if amount is None:
        header = (v.NIL, *unused)
        strings = []
    else:
        header = (len(amount), v.P, len(amount))
        strings = [(v.P, amount)]
    body = struct.pack("<5Q", v.NIL + 1 + op, *header, ident)
    wires = []
    for named in (False, True):
        for human in (False, True):
            oracle.rig.m.seen.clear()
            wire = oracle.wire(79, body, strings, named, human)
            seen = oracle.rig.m.seen
            require({0x2bce570, 0x28fbc00, arm, writer, 0x25c6976} <= seen, "arm and option")
            require((0x25c697b in seen) == (amount is None), "absent path")
            require((0x25c699f in seen) == (amount is not None), "string path")
            if human:
                require(wires[-1] == wire, "data mode")
            else:
                wires.append(wire)
            if amount is None:
                require(wire.endswith("a6616d6f756e74c0" if named else "c0"), "nil")
    digests = []
    for multi, start in ((False, 0x36c2050), (True, 0x36c3180)):
        oracle.rig.m.seen.clear()
        status, calls = oracle.dispatch(79, body, strings, 3, multi, 0)
        require(status == 418 and len(calls) == 1 and start in oracle.rig.m.seen, "recovery")
        prefix = b""
        if multi:
            prefix = b"\x93" + b"".join(b"\xd9\x2a0x" + bytes(range(i, i+20)).hex().encode()
                                          for i in (21, 41))
        expected = prefix + bytes.fromhex(wires[1]) + struct.pack(">QB", signing.NONCE, 0)
        require(oracle.rig.updates[0] == expected, "named preimage")
        digests.append(calls[0])
    return (79, case, *wires, *digests)


def main():
    image = signing.model.load_image(expected=v.TARGET)
    print(v.TARGET)
    for start, size in [(0x2bce570, 10613), (0x28fbc00, 2390), (0x25c6960, 577),
                        (0x36c2050, 3913), (0x36c3180, 8648)]:
        lo, end = image.exact_fde(start)
        require(end-lo == size, "FDE")
        at = image.offset(lo)
        print(hex(lo), hex(end), hashlib.sha256(image.blob[at:at+end-lo]).hexdigest())
    table = 0x5fd23c
    entries = struct.unpack_from("<4i", image.blob, image.offset(table))
    require([table+x for x in entries] == [0x28fbc4b, ARMS[0][0], ARMS[1][0], 0x28fbdfd],
            "UserOutcome table")
    oracle = signing.Oracle(image)
    rows = []
    for case in range(32):
        row = replay(oracle, case, (0, 0))
        if case % 4 == 0:
            require(row == replay(oracle, case, (v.P, 2**64 - 1)), "dead pointer/length")
        else:
            require(all(x != y for x, y in zip(row[2:], rows[case-case%4][2:], strict=True)),
                    "present amount confused with nil")
        rows.append(row)
    data = signing.table("index case compact named direct payload", rows)
    file = HERE / "merge.tsv"
    if sys.argv[1:] == ["--write"]:
        file.write_text(data)
    require(file.read_text() == data, "stale merge vectors")
    print("32 records plus 8 dead-word controls, 160 serializer paths, 80 signing preimages")
    print(file.name, hashlib.sha256(data.encode()).hexdigest())


if __name__ == "__main__":
    main()
