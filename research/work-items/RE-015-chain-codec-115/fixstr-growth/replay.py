"""RE-015. Run from repository root. Only the newly built Rust tests execute."""
import hashlib
import sys
import subprocess
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
import re015_chain_codec_115 as codec

assert __debug__
data = codec.TARGET.read_bytes()
assert hashlib.sha256(data).hexdigest() == codec.SHA115
print("RE-015 #115", codec.SHA115, sys.version.split()[0], capstone.__version__)
image = codec.Image(data)
frames = {r["start"]: r for r in codec.fde_extents.fde_extents(data)[1]}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def body(va, size):
    frame = frames[va]
    assert frame["end"] == va + size
    raw = image.read(va, size)
    print("FDE", hex(frame["fde"]), hex(va), hex(va + size), hashlib.sha256(raw).hexdigest())
    ins = {i.address - va: i for i in md.disasm(raw, va)}
    assert sum(i.size for i in ins.values()) == size
    return ins


def slot(i):
    assert i.mnemonic == "call" and i.reg_name(i.operands[0].mem.base) == "rip"
    return i.address + i.size + i.disp


bindings = {0x64df480: 0x6355830, 0x64df588: 0x635a7a0, 0x64df498: 0x141e264}
rels = image.relative_addends(bindings)
for va, target in bindings.items():
    pos, addend = rels[va]
    assert target == addend
    print("RELATIVE", hex(pos), hex(va), hex(addend))

rows = Path(__file__).resolve().parents[1].joinpath("serializer-cases.tsv").read_text().splitlines()[1:]
assert len(rows) == 360
vectors = []
for writer, grow, finish in zip(codec.SERIALIZERS, (0x231e050, 0x43bd910, 0x5963a10),
                                (0x231dc90, 0x43bd550, 0x5963650), strict=True):
    w, g, f = body(writer, 689), body(grow, 142), body(finish, 233)
    calls = [i for i in w.values() if i.mnemonic == "call"]
    assert len(calls) == 8 and all(i.operands[0].imm == grow for i in calls)
    assert g[0x5f].operands[0].imm == finish
    assert slot(g[0x11]) == slot(g[0x88]) == 0x64df498
    assert slot(f[0x7b]) == 0x64df588 and slot(f[0xb1]) == 0x64df480
    for i in calls + list(g.values()) + list(f.values()):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
    floor = g[0x42].operands[1].imm
    limit = (f[0x1d].operands[1].imm % (1 << 64)) - 1
    assert floor == 8 and limit == (1 << 63) - 1
    counts = [0, 0, 0]
    bad_floor = bad_double = 0
    for tag, cap, length in codec.serializer_inputs():
        requests = []

        def byte_growth(m, args):
            vec, used, extra, align, size = args
            assert (align, size) == (1, 1)
            old = m.load(vec, 8)
            # Specialize grow +0x17..+0x52 and finish +0x14..+0x38 to u8.
            new = max(used + extra, old * 2, floor)
            assert new <= limit
            requests.append((old, used + extra, new))
            m.store(vec, new, 8)
            return 0

        result = codec.run_serializer(image, writer, {grow: byte_growth}, tag, cap, length)
        payload, calls_seen, end, word, machine = result
        trace = ";".join(f"{a}+{b}" for a, b in calls_seen) or "-"
        row = [hex(writer), tag, cap, length, payload.hex(), trace, end, hex(word), "match"]
        assert "\t".join(map(str, row)) in rows
        by_extra = {extra: req[2] for (_, extra), req in zip(calls_seen, requests, strict=True)}
        vectors.append(f"{tag} {cap} {length} {by_extra.get(1, 0)} {by_extra.get(len(payload)-1, 0)}")
        counts[len(requests)] += 1
        for old, required, new in requests:
            bad_floor += max(old * 2, required, 4) != new
            bad_double += max(required, floor) != new
        if len(requests) == 2:
            print("two requests", tag, cap, length, requests)
    assert bad_floor and bad_double and sum(counts) == 120
    print("zero/one/two growth", counts, "wrong floor/no doubling mismatches", bad_floor, bad_double)

assert len(vectors) == 360
subprocess.run(["work/chain-growth"], input="\n".join(vectors), text=True, check=True)
print("Rust marker and payload capacities matched", len(vectors))
