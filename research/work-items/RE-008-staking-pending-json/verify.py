"""RE-008 #3928. PendingWithdrawals JSON decoding. Offline ELF comparison."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path("research/work-items/RE-008-staking-buffered-profile/verify.py")
state, visitors, sha = (shared[k] for k in ("state", "visitors", "sha"))
epoch = runpy.run_path("research/work-items/RE-008-staking-epoch-json/verify.py")
START = 0x1ea05e0
KEYS = {0x5d4c48: b"queue", 0x5d4c4d: b"user_to_total_withdrawal", 0x454cf0: b"thdrawal" + bytes(8)}
SITES = [(0x1d718d0, 0x1d71912), (0x1d793e0, 0x1d7aaba)]


def load(path):
    _, funcs, defs = epoch["load"](path)
    tags = ("7StrRead", "18deserialize_struct", "18PendingWithdrawals", "9___Visitor")
    pair, = [pair for n, pair in funcs.items() if all(k in n for k in tags)]
    return pair, funcs, defs


def data(t, obj, sym, dst, sec, funcs, defs):
    if dst in (0x6420058, 0x64229e8, 0x6424440, 0x6424458, 0x4325c4, 0x43351a):
        return epoch["data"](t, obj, sym, dst, START, sec, funcs, defs)
    if not isinstance(sym["st_shndx"], int):
        obj, sym = defs[sym.name]
    i, pos, _ = obj.referent(sym, 0)
    raw = obj.bytes(i)
    if dst in KEYS:
        literal = KEYS[dst]
        assert raw[pos:pos+len(literal)] == literal == t.read(dst, len(literal))
        return dict(literal=literal.hex())
    assert pos == 0 and raw == t.read(dst, len(raw))
    (off, (k, s, add)), = obj.relocs[i].items()
    assert k == 1
    va = t.rel[dst+off]
    row = dict(raw=raw.hex(), pointer=hex(va))
    if dst == 0x6424fb0:
        assert len(raw) == 32 and off == 24 and va == 0x2773350
        assert "8Expected3fmt" in s.name and add == 0
        _, fn = funcs[s.name]
        row.update(method=s.name, comparison=shared["helper"](t, va, fn))
        assert row["comparison"]["qualified"]
        msg = b"struct PendingWithdrawals"
        addr = visitors.rel(t, va+fn[2][0][0])
        assert addr == 0x79d0c6 and t.read(addr, len(msg)) == msg
        row.update(literal=hex(addr), text=msg.decode())
    else:
        assert dst == 0x64222f8 and off == 0 and len(raw) == 16
        size, = struct.unpack_from("<Q", raw, 8)
        j, p, _ = obj.referent(s, add)
        text = obj.bytes(j)[p:p+size]
        assert text == t.read(va, size) == b"struct PendingWithdrawals with 2 elements"
        row.update(text=text.decode())
    return row


def compare(t, path):
    (obj, fn), funcs, defs = load(path)
    name, body, fields, sec, pos = fn
    a, n, count, parents = START, 5146, 95, SITES
    assert pos == 0 and len(body) == n == t.fde[a]-a and len(fields) == count
    native = t.read(a, n)
    callers = []
    for parent, site in parents:
        ins = shared["instructions"](t, parent)[site]
        assert ins.bytes[0] == 232 and visitors.rel(t, site+1) == a
        callers.append([hex(parent), hex(t.fde[parent]), hex(site), ins.bytes.hex()])
    ops = shared["instructions"](t, a)
    assert [i.address+i.size-4-a for i in ops.values() if (i.mnemonic == "call" and i.bytes[0] == 232) or "rip" in i.op_str] == [
        x for x, *_ in fields]
    rows = shared["prior"]["writers"].masks(fields, body)
    match = visitors.matches
    assert match(body, native, rows) and not match(body[:-1], native, rows)
    hits = sorted(p for p in t.bylen[n] if match(body, t.read(p, n), rows))
    assert hits == [a], hits
    counts, bad, _ = state.operand_check(t, obj, fn, a)
    assert not bad
    placed = bytearray(body)
    refs, helpers, seen = {}, {}, {}
    for j, (row, (x, k, s, d)) in enumerate(zip(rows, fields, strict=True)):
        assert not match(body, native, rows[:j]+rows[j+1:])
        dst = visitors.rel(t, a+x)
        label = s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")
        assert seen.setdefault(label, dst) == dst
        row.update(symbol=label, destination=hex(dst))
        struct.pack_into("<i", placed, x, dst+d-a-x)
        va = dst
        if k == 9:
            va = t.rel[dst]
            row.update(pointee=hex(va))
        if label in funcs:
            helpers[hex(va)] = shared["helper"](t, va, funcs[label][1])
        elif k == 2:
            record = data(t, obj, s, dst, sec, funcs, defs)
            assert refs.setdefault(hex(dst), record) == record
        elif k == 9:
            assert (label, dst, va) == ("_rjem_sdallocx", 0x64df4a0, 0x635de30)
        else:
            assert (label, dst) == ("_Unwind_Resume", 0x63f0a50)
    assert placed == native
    assert set(map(hex, KEYS)) <= refs.keys()
    calls = {hex(i.address-a): i.op_str for i in ops.values() if i.mnemonic == "call"}
    for target, offsets in {
        0x2d6ffa0: [0x36f, 0x8f6], 0x2d8b410: [0x435, 0x4ec],
        0x246e590: [0x3e7, 0x79b], 0x2445e60: [0x974, 0x9a6, 0xe4d, 0xe76],
        0x1db4530: [0xae4], 0x246edb0: [0xcd4], 0x2501b10: [0xf81],
        0x1d9e3a0: [0x12b1, 0x1345, 0x1407], 0x1d99ec0: [0x13e7],
        0x1d9b650: [0x1360, 0x1375, 0x138a, 0x139c],
    }.items():
        assert [int(x, 16) for x, dest in calls.items() if dest == hex(target)] == offsets
    for dest, tag in [(0x2d6ffa0, "15TotalWithdrawal"), (0x2d8b410, "10Withdrawal"),
                      (0x2445e60, "10dying_next"), (0x246e590, "15TotalWithdrawal")]:
        symbols = [r["symbol"] for r in rows if r["destination"] == hex(dest)]
        assert symbols and all(tag in n for n in symbols)
    assert {addr for addr, h in helpers.items() if not h["qualified"]} == {
        "0x1d75420", "0x2d6ffa0", "0x2d8b410"}
    indirect = {pc: reg for pc, reg in calls.items() if reg in ("r13", "rbp")}
    assert indirect == {"0x89d": "r13", "0x9e0": "r13", "0xdfd": "rbp", "0xeaa": "r13"}
    for pc in (0x1ea0e46, 0x1ea13ad, 0x1ea1446):
        ins = ops[pc]
        assert ins.mnemonic == "mov" and visitors.rel(t, pc+ins.size-4) == 0x64df4a0
    for shift in (-1, 1):
        assert a+shift not in t.fde and not match(body, t.read(a+shift, n), rows)
    for i in range(n):
        placed[i] ^= 1
        assert placed != native
        placed[i] ^= 1
    wrong = placed.copy()
    wrong[fields[0][0]] ^= 1
    assert match(body, wrong, rows) and wrong != native
    assert not match(body, bytes([body[0]^1])+body[1:], rows)
    result = dict(start=a, end=a+n, callers=callers, symbol=name, calls=calls,
                  source_offset=0, source_body_sha256=sha(body), target_body_sha256=sha(native),
                  placed_sha256=sha(placed), relocations=rows, operand_counts=counts,
                  raw_equal=sum(x == y for x, y in zip(body, native)), nonfield=n-4*count,
                  data=refs, helpers=helpers, candidates=len(t.bylen[n]),
                  unwind=shared["prior"]["unwind"](t, a, obj, sec))
    return [result], body


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    p = argparse.ArgumentParser()
    p.add_argument("builds", nargs=3, type=Path)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    t = state.Target()
    records, blob = compare(t, args.builds[0])
    assert (records, blob) == compare(t, args.builds[1])
    obj, (_, code, fields, _, _) = load(args.builds[2])[0]
    assert len(code) == 5242 and len(fields) == 91
    ctl = [[x, s.name or obj.sections[s["st_shndx"]].name] for x, k, s, _ in fields if k == 4]
    assert sum("15TotalWithdrawal" in n and "Drop4drop" in n for x, n in ctl) == 1
    records[0].update(control=code.hex(), control_symbols=ctl)
    doc = dict(target_sha256=state.SHA, records=records)
    print("node #115 Linux x86-64", state.SHA)
    for filename, content in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=1, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE/filename).write_bytes(content)
        assert (HERE/filename).read_bytes() == content
        print(filename, sha(content))
    for r in records:
        print(hex(r["start"]), "raw", r["raw_equal"], "outside fields", r["nonfield"],
              "placed", r["end"]-r["start"], "control", len(r["control"])//2,
              "helpers", sum(h["qualified"] for h in r["helpers"].values()), "/", len(r["helpers"]))
    print("Two builds agree. Shifts, truncation, omitted masks, field and placed flips checked.")
