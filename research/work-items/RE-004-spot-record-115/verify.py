"""RE-004 #3908. Check one compiled drop and the two cleanup paths in the spot map."""
import io
import runpy
import struct
from hashlib import sha256
from pathlib import Path
import json
import sys

import capstone
from elftools.common.construct_utils import ULEB128
from elftools.common.utils import struct_parse

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
product = runpy.run_path("research/work-items/RE-004-spot-product-115/verify.py")
u, d, objlib = (product[k] for k in ("u", "d", "objlib"))
compare, place = product["compare"], product["place"]
DROP, MAP = 0x46E9FC0, 0x46DECB0
FREE = product["GOT"]["_rjem_sdallocx"]


def extract(directory):
    rows = []
    for path in directory.glob("record.record.*.o"):
        obj = objlib.Object(path.read_bytes())
        for sym, body, _, cie, cfi, lsda in u.object_frames(obj, {95}):
            assert "drop_in_place" in sym and "..Rec$GT$" in sym and lsda is None
            rels = [dict(offset=p, kind=k, width=4, symbol=s, addend=a)
                    for p, k, s, _, _, a in objlib.relocations(obj, ".text." + sym)]
            assert rels == [dict(offset=p, kind=9, width=4, symbol="_rjem_sdallocx", addend=-4)
                            for p in [39, 89]]
            rows.append(dict(symbol=sym, body=body.hex(), cie=cie.hex(), cfi=cfi.hex(), relocations=rels))
    row, = rows
    return row


def context(frames):
    rel = frames.image.relative()
    assert rel[FREE] == 0x635de30
    assert rel[0x64e4ed8] == 0x3c4b1a0 and rel[0x64e4ea8] == 0x4524e40
    loc = 0x6487460
    assert frames.read(rel[loc], 18) == b"l1/src/qtys/mod.rs"
    assert struct.unpack("<QII", frames.read(loc+8, 16)) == (18, 835, 1)
    frame = frames.get(MAP)
    assert frame["size"] == 1201
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = list(cs.disasm_lite(frames.read(MAP, 1201), MAP))
    assert sum(i[1] for i in code) == 1201
    ins = {a: (m, op) for a, _, m, op in code}
    assert [a for a in ins if ins[a] == ("call", hex(DROP))] == [0x46df124, 0x46df133, 0x46df154]
    for a, expected in {
        0x46decc7: ("lea", "rax, [rsi + 0x128]"),
        0x46decce: ("mov", "qword ptr [rsp + 0x10], rax"),
        0x46df11f: ("lea", "rdi, [rsp + 0x28]"),
        0x46df129: ("jmp", "0x46df14f"),
        0x46df12e: ("lea", "rdi, [rsp + 0x28]"),
        0x46df138: ("cmp", "dword ptr [rsp + 0x150], 2"),
        0x46df140: ("je", "0x46df159"),
        0x46df142: ("lea", "rax, [rsp + 0x150]"),
        0x46df14a: ("mov", "qword ptr [rsp + 0x10], rax"),
        0x46df14f: ("mov", "rdi, qword ptr [rsp + 0x10]"),
        0x46df15c: ("call", "0x63f0a50"),
    }.items():
        assert ins[a] == expected, ins[a]
    # No LPStart or type table. Unsigned LEB128 call-site entries, all cleanup-only.
    lsda = frame["lsda"]
    assert frames.read(lsda, 4) == bytes.fromhex("ffff0134")
    stream = io.BytesIO(frames.read(lsda+4, 52))
    pads = {}
    cursor = 0
    while stream.tell() < 52:
        start, length, landing, action = [struct_parse(ULEB128("x"), stream) for _ in range(4)]
        assert action == 0 and start >= cursor
        assert all(m != "call" for a, _, m, _ in code if MAP+cursor <= a < MAP+start)
        cursor = start + length
        if not landing:
            continue
        va = MAP + start
        chunk = frames.read(va, length)
        if length == 15:
            assert chunk[:3] == b"\x48\x8d\x35" and chunk[7:9] == b"\x31\xff"
            assert va + 7 + struct.unpack_from("<i", chunk, 3)[0] == loc
        else:
            assert length == 6
        assert chunk[-6:-4] == b"\xff\x15"
        got = va + length + struct.unpack_from("<i", chunk, length-4)[0]
        assert got == (0x64e4ea8 if length == 15 else 0x64e4ed8)
        pads[va] = MAP + landing
        print(hex(va), length, hex(got), hex(rel[got]), "cleanup", hex(pads[va]))
    assert cursor == 1201 and stream.tell() == 52
    assert pads == {0x46ded6f: 0x46df12b, 0x46deddf: 0x46df11c, 0x46df08f: 0x46df12b,
                    0x46df0b1: 0x46df11c, 0x46df0d3: 0x46df12b, 0x46df0f5: 0x46df11c}
    return dict(start=MAP, fde=frame["fde"], lsda=lsda, table=frames.read(lsda, 56).hex())


def report(directory):
    row = extract(directory / "first")
    assert row == extract(directory / "second")
    frames = u.Frames(d.read_target(d.NODE.read_bytes()))
    caller = context(frames)
    body = bytes.fromhex(row["body"])
    rels = row["relocations"]
    records = []
    for a in (DROP, 0x3cf0a00, 0x50eed70):
        frame = frames.get(a)
        assert frame["size"] == len(body) == 95 and frame["lsda"] is None
        assert u.compare(frame, frames.read, bytes.fromhex(row["cie"]), bytes.fromhex(row["cfi"]), None) == 0
        target = frames.read(a, 95)
        result = compare(body, target, rels)
        assert result["relocation_qualified"] and place(a, body, rels) == target
        assert place(a+1, body, rels) != target
        masked = []
        for i in range(95):
            changed = bytearray(target)
            changed[i] ^= 1
            if compare(body, changed, rels)["relocation_qualified"]:
                masked.append(i)
            assert place(a, body, rels) != changed
        assert masked == [39, 40, 41, 42, 89, 90, 91, 92]
        print(hex(a), "raw", result["raw_equal_bytes"], "placed 95, CFI exact, no LSDA, rejected 95 mutations + shifted base")
        records.append(dict(row, start=a, end=a+95, fde=frame["fde"], source_offset=0,
                            source_body_sha256=sha256(body).hexdigest(), target_body_sha256=sha256(target).hexdigest(),
                            comparison=result))
    return body, dict(target_sha256=d.SHA, slot=FREE, caller=caller, records=records)


if __name__ == "__main__":
    print("RE-004 #115", d.SHA)
    blob, doc = report(Path(sys.argv[1]))
    for name, content in (("bodies.bin", blob), ("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())):
        if sys.argv[2:] == ["--write"]:
            (HERE / name).write_bytes(content)
        assert (HERE / name).read_bytes() == content
        print(name, sha256(content).hexdigest())
