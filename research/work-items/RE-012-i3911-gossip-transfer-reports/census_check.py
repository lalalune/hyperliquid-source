"""Distinguish byte hits from the actual #115 line-writer instructions."""
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import line_framer_census_115 as census
from byte_progress import require


def patterns(code, base, pattern, width):
    complete, outside = 0, 0
    for m in re.finditer(pattern, code):
        end = m.start()+width
        if end <= len(code):
            complete += 1
            dest = base+end+struct.unpack_from("<i", code, end-4)[0]
            outside += not 0 <= dest < 1 << 64
    return complete, outside


def audit(r):
    data = r.raw
    _, fdes, _ = census.fde_extents(data)
    report = census.bind(data, fdes)
    frozen = (census.PACKET / "evidence.json").read_bytes()
    require(census.render(report) == frozen, "recorded line census")
    base, code = census.text(data)
    counts = [patterns(code, base, rb"\xe8", 5),
              patterns(code, base, rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", 7)]
    require(counts == [(800448, 37394), (438704, 2)], "raw candidate census")
    print("text patterns and out-of-range destinations", "call", *counts[0], "lea", *counts[1])
    invalid, calls, decoded, size = [], [], 0, 0
    for row in report["rows"]:
        a = int(row["fn"], 16)
        body = r.body(a)
        ins = r.decode(body)
        decoded += len(ins)
        size += len(body)
        active = [(i.address, r.destination(body, a, i.address+1)) for i in ins
                  if i.size == 5 and i.bytes[0] == 0xE8 and i.mnemonic == "call"]
        require(all(0 <= dest < 1 << 64 for _, dest in active), "invalid decoded call")
        off, = [off for off, dest in active if dest == census.LINE_WRITER]
        calls.append(a+off)
        bracket = [i.address for i in ins if i.bytes == bytes.fromhex("c6005b")]
        if row["framing"] != "bare":
            require(bracket and bracket[0] < off, "bracket store")
            first = next(dest for at, dest in active if at > bracket[0])
            expected = int(row["first_after_bracket"], 16) if "first_after_bracket" in row else census.TIME_WRITER
            require(first == expected, f"first direct value call {a:#x}")
        for match in re.finditer(rb"\xe8", body):
            pos = match.start()
            if pos+5 > len(body) or 0 <= r.destination(body, a, pos+1) < 1 << 64:
                continue
            # Require positive evidence of a non-boundary for every rejected
            # byte inside one of these frames, including the three cmovne hits.
            holder, = [i for i in ins if i.address < pos < i.address+i.size]
            invalid.append((a, a+pos, holder.mnemonic, holder.bytes.hex()))
    require(len(set(calls)) == 96 and size == 90579, "decoded line calls")
    require(len(invalid) == 14 and len({a for a, *_ in invalid}) == 10, "embedded call markers")
    for a, pc, name, raw in invalid:
        print("embedded", hex(a), hex(pc), name, raw)
    print("decoded", len(calls), "line calls", size, "bytes", decoded, "instructions",
          r.sha(frozen), r.sha(b"".join(struct.pack("<Q", a) for a in calls)))
    return calls, invalid
