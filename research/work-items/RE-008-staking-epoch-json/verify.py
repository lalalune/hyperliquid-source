"""RE-008 #3928. Staking and EpochState JSON decoding. Offline ELF comparison."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path("research/work-items/RE-008-staking-buffered-profile/verify.py")
state, visitors, sha = (shared[k] for k in ("state", "visitors", "sha"))
CASES = {
    0x1ea22a0: ("Staking", 8548, 161, [(0x1d71a40, 0x1d71a85), (0x1d7f620, 0x1d81b2b)],
                [0x1ea3609, 0x1ea3be1], 3153600000),
    0x1f31850: ("EpochState", 3820, 85, [(0x1ea22a0, 0x1ea2a71), (0x1ea22a0, 0x1ea3658)],
                [0x1f321b2, 0x1f321fb], 0xf6401a),
}
KEYS = {0x5d229e: "epoch_states", 0x5d22aa: "active_epoch", 0x5d22b6: "cur_epoch_state",
        0x5d22c5: "cur_epoch", 0x5d22ce: "epoch_duration_seconds", 0x5d22e4: "allowed_validators",
        0x4542f0: "validator_states", 0x5d23da: "start_time"}


def load(path):
    objs = []
    for f in sorted((path/"x86_64-unknown-linux-gnu/release/deps").glob("alt_state_decode_bin-*.rcgu.o")):
        with f.open("rb") as stream:
            if stream.read(4) == b"\x7fELF":
                objs.append(state.Obj(f))
    funcs = {fn[0]: (o, fn) for o in objs for fn in o.funcs}
    defs = {s.name: (o, s) for o in objs for s in o.st.iter_symbols()
            if s.name and isinstance(s["st_shndx"], int)}
    chosen = {}
    for a, (kind, *_) in CASES.items():
        tags = ("7StrRead", "18deserialize_struct", "7staking", str(len(kind))+kind)
        chosen[a], = [pair for n, pair in funcs.items() if all(k in n for k in tags)]
    return chosen, funcs, defs


def data(t, obj, sym, dst, a, sec, funcs, defs):
    if not isinstance(sym["st_shndx"], int):
        obj, sym = defs[sym.name]
    i, pos, _ = obj.referent(sym, 0)
    raw = obj.bytes(i)
    if dst == 0x5d083c:
        assert a == 0x1ea22a0 and pos == 0
        table = []
        for j in range(0, len(raw), 4):
            k, label, d = obj.relocs[i][j]
            pc = label["st_value"] + d - j
            assert k == 2 and label["st_shndx"] == sec and 0 <= pc < t.fde[a]-a
            assert dst + struct.unpack("<i", t.read(dst+j, 4))[0] == a+pc
            table.append(pc)
        return dict(target_offsets=table)
    if dst < 0x1000000:
        if dst in KEYS:
            literal = KEYS[dst].encode()
        elif dst in shared["LITERALS"]:
            literal = shared["LITERALS"][dst]
        else:
            assert dst in (0x456020, 0x450ec0, 0x450820, 0x451860)
            literal = raw[pos:pos+16]
            assert len(literal) == 16
        assert raw[pos:pos+len(literal)] == literal == t.read(dst, len(literal))
        return dict(literal=literal.hex())
    native = t.read(dst, len(raw))
    assert pos == 0
    if dst == 0x64229e8:
        assert raw[:16] == native[:16]
        assert struct.unpack_from("<II", raw, 16) == (597, 9)
        assert struct.unpack_from("<II", native, 16) == (570, 9)
    else:
        assert raw == native
    (off, (k, s, add)), = obj.relocs[i].items()
    assert k == 1
    va = t.rel[dst+off]
    row = dict(raw=raw.hex(), pointer=hex(va))
    if off == 24:
        assert len(raw) == 32 and "8Expected3fmt" in s.name and add == 0
        row.update(method=s.name)
        if dst == 0x6420058:
            assert va == 0x5c4f180
        else:
            assert (dst, va) in ((0x6424ff0, 0x2774050), (0x64261b0, 0x2773ef0))
            _, fn = funcs[s.name]
            row.update(comparison=shared["helper"](t, va, fn))
            assert row["comparison"]["qualified"]
            msg = ("struct "+CASES[a][0]).encode()
            addr = visitors.rel(t, va+fn[2][0][0])
            assert t.read(addr, len(msg)) == msg
            row.update(literal=hex(addr), text=msg.decode())
    else:
        assert off == 0 and len(raw) in (16, 24)
        size, = struct.unpack_from("<Q", raw, 8)
        j, p, _ = obj.referent(s, add)
        text = obj.bytes(j)[p:p+size]
        assert text == t.read(va, size)
        if len(raw) == 16:
            assert text == {0x6420148: b"struct Staking with 6 elements",
                            0x64201a8: b"struct EpochState with 2 elements"}[dst]
        else:
            row.update(location=list(struct.unpack_from("<II", raw, 16)),
                       target_location=list(struct.unpack_from("<II", native, 16)))
        row.update(text=text.decode())
    return row


def compare(t, build, a, pool):
    chosen, funcs, defs = build
    obj, fn = chosen[a]
    name, body, fields, sec, pos = fn
    kind, n, count, parents, sites, value = CASES[a]
    assert pos == 0 and len(body) == n == t.fde[a]-a and len(fields) == count
    native = t.read(a, n)
    callers = []
    for parent, site in parents:
        ins = shared["instructions"](t, parent)[site]
        assert ins.bytes[0] == 232 and visitors.rel(t, site+1) == a
        callers.append([hex(parent), hex(t.fde[parent]), hex(site), ins.bytes.hex()])
    ops = shared["instructions"](t, a)
    defaults = {hex(pc): ops[pc].bytes.hex() for pc in sites}
    assert all(ops[pc].mnemonic == "mov" and ops[pc].bytes[-4:] == struct.pack("<I", value)
               for pc in sites)
    assert [i.address+i.size-4-a for i in ops.values() if i.mnemonic == "call" or "rip" in i.op_str] == [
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
            record = data(t, obj, s, dst, a, sec, funcs, defs)
            assert refs.setdefault(hex(dst), record) == record
        elif k == 9:
            assert (label, dst, va) == ("_rjem_sdallocx", 0x64df4a0, 0x635de30)
        else:
            assert (label, dst) == ("_Unwind_Resume", 0x63f0a50)
    assert placed == native
    assert set(map(hex, list(KEYS)[:6] if kind == "Staking" else list(KEYS)[6:])) <= refs.keys()
    uses = Counter(r["destination"] for r in rows)
    assert uses["0x24aa0d0"] == (3 if kind == "Staking" else 12)
    if kind == "Staking":
        assert uses["0x1f31850"] == uses["0x1e28ea0"] == 2
        assert helpers["0x1f31850"]["qualified"]
        assert all(r["symbol"] == chosen[0x1f31850][1][0] for r in rows if r["destination"] == "0x1f31850")
    else:
        assert uses["0x2d58d30"] == uses["0x1e3e040"] == 2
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
    result = dict(start=a, end=a+n, callers=callers, symbol=name, defaults=defaults,
                  source_offset=len(pool), source_body_sha256=sha(body), target_body_sha256=sha(native),
                  placed_sha256=sha(placed), relocations=rows, operand_counts=counts,
                  raw_equal=sum(x == y for x, y in zip(body, native)), nonfield=n-4*count,
                  data=refs, helpers=helpers, candidates=len(t.bylen[n]),
                  unwind=shared["prior"]["unwind"](t, a, obj, sec))
    pool.extend(body)
    return result


def run(t, root):
    pool = bytearray()
    build = load(root)
    return [compare(t, build, a, pool) for a in CASES], bytes(pool)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    p = argparse.ArgumentParser()
    p.add_argument("builds", nargs=3, type=Path)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    t = state.Target()
    records, blob = run(t, args.builds[0])
    assert (records, blob) == run(t, args.builds[1])
    # The foundation lane already registered the callee. Keep one copy of its bytes.
    epoch = records[1]
    ref = Path("research/work-items/RE-001-foundation-epoch-default/bodies.bin")
    assert blob[epoch["source_offset"]:] == ref.read_bytes()[:3820]
    blob = blob[:epoch.pop("source_offset")]
    epoch["context_source"] = str(ref)
    controls = load(args.builds[2])[0]
    for row, (a, size) in zip(records, [(0x1ea22a0, 8411), (0x1f31850, 3495)]):
        obj, (_, code, fields, _, _) = controls[a]
        assert len(code) == size
        row.update(control=code.hex(), control_symbols=[
            [x, s.name or obj.sections[s["st_shndx"]].name] for x, k, s, _ in fields if k == 4])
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
