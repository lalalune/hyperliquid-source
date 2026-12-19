"""RE-008 #3928. Pair cleanup paths of the #115 StrRead CStaking visitor."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import runpy
import struct

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
clock = runpy.run_path(str(ITEMS/"RE-008-staking-clock-slots/verify.py"))
v, d, A, END, state, model, shared, sha = (clock[k] for k in
    ("v", "visitor", "A", "END", "state", "model", "shared", "sha"))
GOT = {"parse_str": 0x64e08f8, "_rjem_sdallocx": 0x64df4a0, "memcpy": 0x64df508,
       "jail_votes": 0x64e2778, "panic_const_add_overflow": 0x64df520, "panic_in_cleanup": 0x64df4c0}
RESUME = 0x63f0a50
SLOT = re.compile(r"rsp [+] (0x[0-9a-f]+)")


def name(obj, s):
    return s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")


def bindings(t, native, dispatch, obj, fn, funcs):
    """Use dispatch indices before looking for unique full helper matches."""
    pairs = {}
    for x, y in zip(*(z["rows"] for z in dispatch), strict=True):
        if y["callee"]:
            assert pairs.setdefault(y["callee"], x["callee"]) == x["callee"]
    known = set(native.values())
    records, fields = {}, {}
    for off, k, s, add in fn[2]:
        if k not in (4, 9):
            continue
        n = name(obj, s)
        assert add == -4
        fields[off] = n
        if n in records:
            continue
        if k == 9:
            dst, = [a for token, a in GOT.items() if token in n]
            records[n] = dict(target=dst, reason="GOT role")
            continue
        if n == "_Unwind_Resume":
            records[n] = dict(target=RESUME, reason="unwind PLT")
            continue
        owner, f = funcs[n]
        if n in pairs:
            dst, reason = pairs[n], "dispatch"
        else:
            hits = [a for a in known if a in t.fde and t.fde[a]-a == len(f[1])
                    and shared["helper"](t, a, f)["qualified"]]
            reason = "unique helper"
            if len(hits) > 1:
                assert len(hits) == 2 and len(f[1]) in (39, 43)
                (x, ref), = [(x, r) for x, kind, r, _ in f[2] if kind == 4]
                child = funcs[name(owner, ref)][1]
                hits = [a for a in hits if shared["helper"](t, model["visitors"].rel(t, a+x), child)["qualified"]]
                reason = "nested tree"
            dst, = hits
        records[n] = dict(target=dst, reason=reason, helper=shared["helper"](t, dst, f))
    assert {r["target"] for r in records.values()} == known and len(records) == len(known)
    return records, fields


def partition(edges, table):
    groups = defaultdict(list)
    for pc, addr in edges.items():
        hits = [(pad, action) for lo, hi, pad, action in table if lo <= pc < hi]
        assert len(hits) <= 1
        groups[hits[0] if hits else (-1, 0)].append(addr)
    return {k: tuple(sorted(v)) for k, v in groups.items()}


def graph(ops, edges, root):
    """Number nodes in DFS order, preserving taken and fallthrough edges."""
    ids, rows, jumps = {}, [], set()
    todo = [root]
    while todo:
        pc = todo.pop()
        if pc in ids:
            continue
        ids[pc] = len(ids)
        op = ops[pc]
        m, args = op.mnemonic, op.op_str
        children = [pc+op.size]
        assert m not in ("ret", "int3", "ud2")
        if m == "call":
            args = (op.bytes[0], edges[pc])
            if edges[pc] in (RESUME, GOT["panic_in_cleanup"]):
                children = []
        elif m.startswith("j"):
            assert m in ("jmp", "je")
            dst = int(args, 16)
            children = [dst] if m == "jmp" else children+[dst]
            args = ""
        else:
            assert "rip" not in args
            args = SLOT.sub("rsp + slot", args)
        if len(children) == 1:
            chain = set()
            while ops[children[0]].mnemonic == "jmp":
                j = children[0]
                assert j not in chain
                chain.add(j)
                jumps.add(j)
                children = [int(ops[j].op_str, 16)]
        rows.append((m, args, children))
        todo.extend(reversed(children))
    return list(ids), tuple((m, args, tuple(ids[c] for c in kids)) for m, args, kids in rows), jumps


def index(ops, edges, ranges):
    groups = partition(edges, ranges)
    paths = {}
    for (pc, action), callers in groups.items():
        if pc > 0:
            pcs, topology, jumps = graph(ops, edges, pc)
            key = (action, callers, topology)
            assert key not in paths
            paths[key] = (pcs, jumps)
    return paths, groups


def match(a, b):
    paths, left = index(*a)
    peers, right = index(*b)
    assert left[-1, 0] == right[-1, 0] and left[0, 0] == right[0, 0]
    assert paths.keys() == peers.keys() and len(paths) == 45
    loc, slots, pads = {}, {}, {}
    jumps = [set(), set()]
    for key, (src, sj) in paths.items():
        dst, dj = peers[key]
        pads[src[0]] = dst[0]
        jumps[0].update(sj)
        jumps[1].update(dj)
        for i, j in zip(src, dst, strict=True):
            assert loc.setdefault(i, j) == j
            x, y = (SLOT.search(ops[pc].op_str) for (ops, _, _), pc in ((a, i), (b, j)))
            if x:
                assert slots.setdefault(x[1], y[1]) == y[1]
    assert len(loc) == len(set(loc.values())) == 353
    assert len(slots) == len(set(slots.values())) == 57
    assert slots["0x300"] == "0x1d8" and slots["0x2c0"] == "0x1f8" and slots["0x320"] == "0x320"
    for i, j in loc.items():
        if i in a[1]:
            assert j in b[1]
            def lsda(rows, pc):
                return [(p, ac) for lo, hi, p, ac in rows if lo <= pc < hi]
            assert [(pads.get(p, p), ac) for p, ac in lsda(a[2], i)] == lsda(b[2], j)
    return pads, loc, slots, jumps


def encoding(loc, tails, slots, fields, refs, relocs):
    """Require the same encoding except actual call fields and the observed RSP mapping."""
    a, b = [{q.address: q for q in d["MD"].disasm(bytes.fromhex(z["bytes"]), z["start"])} for z in tails]
    differences = []
    for i, j in sorted(loc.items()):
        x, y = a[i], b[j]
        assert x.size == y.size
        if x.bytes == y.bytes:
            continue
        if x.mnemonic == "call":
            off = y.imm_offset or y.disp_offset
            assert off == (x.imm_offset or x.disp_offset) and off+4 == y.size
            k, add = relocs[j+off]
            assert (k, add) == (4 if y.bytes[0] == 232 else 9, -4)
            assert y.bytes[off:] == bytes(4)
            assert v.destination(x)+A == refs[fields[j+off]]["target"]
        else:
            assert x.mnemonic in ("lea", "mov", "cmp")
            assert x.disp_size == y.disp_size == 4 and x.disp_offset == y.disp_offset
            off = y.disp_offset
            assert "rsp +" in x.op_str and slots[hex(x.disp)] == hex(y.disp)
        assert off and x.bytes[:off] == y.bytes[:off] and x.bytes[off+4:] == y.bytes[off+4:]
        differences.append([i, j, x.mnemonic, off, x.bytes.hex(), y.bytes.hex()])
    assert Counter(t[2] for t in differences) == dict(call=36, lea=14, mov=10, cmp=8)
    return differences


def compare(t, path):
    prior = clock["compare"](t, path)
    assert prior == json.loads((ITEMS/"RE-008-staking-clock-slots/records.json").read_text())
    _, funcs, defs = model["model"]["p"]["load"](path)
    (obj, fn), = [(o, f) for n, (o, f) in funcs.items()
                  if all(x in n for x in ("8CStaking", "9visit_map", "7StrRead"))]
    src, probe = t.read(A, END-A), fn[1]
    a, b = v.instructions(src, 0), v.instructions(probe, 0)
    native = {pc: v.destination(q)+A for pc, q in a.items() if q.mnemonic == "call"}
    refs, fields = bindings(t, native, d["dispatch"](t, obj, fn, defs), obj, fn, funcs)
    built = {pc: refs[fields[v.field(q)]]["target"] for pc, q in b.items() if q.mnemonic == "call"}
    hdr = t.sec[".eh_frame_hdr"][0]
    va, off = struct.unpack("<ii", t.read(hdr+12+8*t.starts.index(A), 8))
    fde = hdr+off
    assert A == hdr+va == model["visitors"].rel(t, fde+8)-4
    assert t.read(fde+12, 5) == struct.pack("<IB", END-A, 4)
    addr = model["visitors"].rel(t, fde+17)-4
    sec, = [idx for idx, s in enumerate(obj.sections) if s.name == ".gcc_except_table."+fn[0]]
    at, bt = d["lsda"](t.read(addr, 820), a), d["lsda"](obj.bytes(sec), b)
    ar, br = at["ranges"], bt["ranges"]
    assert len(ar) == len(br) == 90
    skipped = {int(x, 16) for row in prior["paths"].values() for x in row["probe"].get("skipped", [])}
    assert skipped == {0xe3b, 0x19f7, 0x1828, 0x1a9f}
    filtered = {pc: x for pc, x in built.items() if pc not in skipped}
    assert Counter(native.values()) == Counter(filtered.values())
    left, right = (a, native, ar), (b, filtered, br)
    pads, loc, slots, jumps = match(left, right)
    assert {r[2] for r in ar} == {0, *pads}
    assert {r[2] for r in br} - {0, *pads.values()} == {0x5e64, 0x5e8d}
    for rows, calls, groups in ((ar, native, 45), (br, built, 47)):
        by_pad = partition(calls, rows)
        assert len(by_pad) == groups+2 and len(by_pad[-1, 0]) == 10 and len(by_pad[0, 0]) == 4
    v.rejected(lambda: match(left, (b, built, br)))
    # A wrong cleanup call and wrong exception edge must each fail.
    pc = next(i for i in loc.values() if i in filtered and filtered[i] == 0x1d93c20)
    v.rejected(lambda: match(left, (b, {**filtered, pc: 0x1d98570}, br)))
    wrong = [row.copy() for row in br]
    wrong[0][2] = 0x6131
    assert br[0][2] != wrong[0][2]
    v.rejected(lambda: match(left, (b, filtered, wrong)))
    # Alter a displacement without changing the instruction class or width.
    pc = next(i for i in loc.values() if "rsp + 0x1d8]" in b[i].op_str)
    altered = bytearray(probe)
    q, = d["MD"].disasm(probe[pc:pc+b[pc].size], pc)
    assert q.disp_size == 4
    struct.pack_into("<i", altered, pc+q.disp_offset, 0x1f8)
    v.rejected(lambda: match(left, (v.instructions(bytes(altered), 0), filtered, br)))
    # Both unmatched pads write exactly the corresponding pending clock result.
    extra = []
    for pc, slot, call in [(0x5e64, 0x1f8, 0x19f7), (0x5e8d, 0x1d8, 0x1a9f)]:
        protected, = [r for r in br if r[2] == pc]
        lo, hi, _, action = protected
        assert action == 0 and [x for x in built if lo <= x < hi] == [call]
        seq = clock["block"](b, pc,
            f"mov rbx, rax;mov qword ptr [rsp + {slot:#x}], r12;mov qword ptr [rsp + {slot+8:#x}], r15;"
            f"movdqa xmm0, xmmword ptr [rsp + 0x190];lea rax, [rsp + {slot+8:#x}];jmp")
        assert int(seq[-1].op_str, 16) == loc[0x5d68] == 0x5f2b
        extra.extend(q.address for q in seq)
    clock["block"](b, 0x5f2b, "movdqu xmmword ptr [rax + 8], xmm0")
    for pc in (0xe3b, 0x1828):
        assert [p for lo, hi, p, _ in br if lo <= pc < hi] == [pads[0x5fd4]]
    assert sum(a[i].mnemonic == "call" for i in loc) == 36
    tails = []
    for code, ops, offsets, skipped_jumps in [(src, a, set(loc), jumps[0]), (probe, b, set(loc.values()), jumps[1])]:
        start = min(offsets)
        other = sorted(x for x in ops if x >= start and x not in offsets and x not in skipped_jumps)
        assert len(skipped_jumps) == 42 and offsets.isdisjoint(skipped_jumps)
        assert sum(ops[x].size for x in skipped_jumps) == 156
        assert sum(ops[x].size for x in offsets) == 1723
        assert other == ([] if ops is a else extra)
        tails.append(dict(start=start, bytes=code[start:].hex(), jumps=sorted(skipped_jumps), other=other))
    assert len(refs) == 59 and sum(r["helper"]["qualified"] for r in refs.values() if "helper" in r) == 40
    relocs = {x: (k, add) for x, k, _, add in fn[2]}
    differences = encoding(loc, tails, slots, fields, refs, relocs)
    altered = bytearray.fromhex(tails[1]["bytes"])
    altered[min(loc.values())-tails[1]["start"]] ^= 1
    v.rejected(lambda: encoding(loc, [tails[0], dict(tails[1], bytes=altered.hex())], slots, fields, refs, relocs))
    return dict(target_sha256=state.SHA, differences=differences, hashes=prior["hashes"], fde=hex(fde), lsda=hex(addr),
                tables=[at, bt], tails=tails, pads=sorted(pads.items()), slots=slots,
                pairs=sorted(loc.items()), raw=sum(a[i].bytes == b[j].bytes for i, j in loc.items()),
                calls=[sorted(native.items()), sorted(built.items())], skipped=sorted(skipped),
                bindings=refs, call_fields=sorted(fields.items()))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert args.builds[0].resolve() != args.builds[1].resolve()
    t = state.Target()
    r = compare(t, args.builds[0])
    assert r == compare(t, args.builds[1])
    blob = (json.dumps(r, sort_keys=True, separators=(",", ":"))+"\n").encode()
    out = HERE/"records.json"
    if args.write:
        out.write_bytes(blob)
    assert out.read_bytes() == blob
    print("#115", state.SHA, "records.json", sha(blob))
    print("FDE", r["fde"], "LSDA", r["lsda"], "tables", *[len(z["ranges"]) for z in r["tables"]])
    print("calls", *map(len, r["calls"]), "pads", len(r["pads"]), "slots", len(r["slots"]))
    print("instruction pairs", len(r["pairs"]), "raw equal", r["raw"])
    print("helpers", Counter(z["helper"]["qualified"] for z in r["bindings"].values() if "helper" in z))
    for z in r["tails"]:
        print(hex(z["start"]), len(z["bytes"])//2, "jump bypasses", len(z["jumps"]), "other", len(z["other"]))
