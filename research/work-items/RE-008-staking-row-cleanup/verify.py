"""RE-008 #3928. Static comparison of the CStaking constructor subgraphs."""
import argparse
import json
from pathlib import Path
import runpy
import struct

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items")
rows = runpy.run_path(str(BASE/"RE-008-staking-sorted-rows/verify.py"))
profile = runpy.run_path(str(BASE/"RE-008-staking-profile-collect/verify.py"))
state, shared, sha, tree, v = (profile[k] for k in ("state", "shared", "sha", "tree", "v"))
m = profile["m"]
IMPORTS = m["IMPORTS"]
GOT = {**profile["GOT"], 0x64e81b0: ("driftsort_main", 0x36f3160),
       0x64e8408: ("driftsort_main", 0x36f1850), 0x64e5768: ("driftsort_main", 0x36e72e0),
       0x64e5910: ("driftsort_main", 0x36f7630)}
QUEUE, USERS, DROP = rows["QUEUE"], rows["USERS"], 0x2470ac0
BULK = 0x1d020b0


def constant(t, obj, symbol, dest):
    index, pos, _ = obj.referent(symbol, 0)
    data = obj.bytes(index)
    assert not pos and data and data == t.read(dest, len(data))
    record = dict(raw=data.hex())
    if obj.relocs.get(index):
        (offset, (kind, ref, add)), = obj.relocs[index].items()
        assert (offset, kind, len(data)) == (0, 1, 24)
        length, line, column = struct.unpack_from("<QII", data, 8)
        j, start, _ = obj.referent(ref, add)
        path = obj.bytes(j)[start:start+length]
        assert path.endswith(b".rs") and path == t.read(t.rel[dest], length)
        record.update(file=path.decode(), line=line, column=column, path=hex(t.rel[dest]))
    return record


def walk(t, folder, alternate=False):
    fs = rows["objects"](folder)
    found, bindings, constants = {}, {}, {}

    def visit(a, pair):
        o, fn = pair
        symbol, code, fields, section, pos = fn
        assert 0x1400000 <= a < 0x2feb3b0 and a in t.fde and pos == 0
        key = hex(a)
        assert bindings.setdefault((o, section), a) == a
        native = t.read(a, t.fde[a]-a)
        row = shared["helper"](t, a, fn)
        row.update(source=code.hex(), end=hex(t.fde[a]))
        if key in found:
            old = found[key]
            assert old["source"] == row["source"]
            if symbol in old["definitions"]:
                return
        else:
            row["definitions"] = []
            found[key] = row
        found[key]["definitions"].append(symbol)
        if not row["qualified"]:
            assert not alternate and a in (BULK, DROP), (key, len(code))
            if a == DROP:
                delta = [i for i, (x, y) in enumerate(zip(code, native, strict=True))
                         if x != y and not any(j <= i < j+4 for j, *_ in fields)]
                assert delta == [p+j for p in (67, 500) for j in (0, 1, 2, 3, 5, 6, 7)]
                row["unmasked_difference_offsets"] = delta
            return
        ops = {q.address: q for q in tree["prior"]["base"]["MD"].disasm(native, a)}
        assert sum(q.size for q in ops.values()) == len(code)
        refs = {v.field(q)-a: q for q in ops.values() if "rip" in q.op_str or
                (q.bytes[0] in (232, 233) and not a <= v.destination(q) < t.fde[a])}
        assert sorted(refs) == [x for x, *_ in fields]
        frame = tree["frame"](t, a, o, section)
        row.update(raw_equal=sum(x == y for x, y in zip(code, native, strict=True)),
                   unwind=frame, indirect=m["register_calls"](ops) if any(
                       q.mnemonic == "call" and q.bytes[0] != 232 and "rip" not in q.op_str
                       for q in ops.values()) else {})
        placed = bytearray(code)
        for r, (x, k, s, add) in zip(row["fields"], fields, strict=True):
            dst = v.destination(refs[x])
            assert add == -4 and not any(code[x:x+4])
            struct.pack_into("<i", placed, x, dst-a-x-4)
            r.update(destination=hex(dst), instruction=refs[x].bytes.hex())
            if k == 4 and s.name != "_Unwind_Resume":
                child = rows["resolve"](fs, o, s)
                assert child
                r.update(symbol=child[1][0])
                visit(dst, child)
            elif k == 4:
                assert dst == 0x63f0a50
                r.update(symbol=s.name)
            elif k == 9:
                if dst in IMPORTS:
                    assert s.name == IMPORTS[dst]
                else:
                    token, target = GOT[dst]
                    assert token in s.name and t.rel[dst] == target
                    r.update(pointee=hex(target))
                r.update(symbol=s.name)
            else:
                assert k == 2
                data = constant(t, o, s, dst)
                assert constants.setdefault(hex(dst), data) == data
        assert placed == native
        for i, item in enumerate(row["fields"]):
            reduced = row["fields"][:i]+row["fields"][i+1:]
            assert not rows["visitors"].matches(code, native, reduced)
            x = item["offset"]
            shifted = bytearray(placed)
            struct.pack_into("<i", shifted, x, int(item["destination"], 16)+1-a-x-4)
            assert shifted != native
        for x, *_ in fields:
            placed[x] ^= 1
            assert placed != native
            placed[x] ^= 1
        row["placed_sha256"] = sha(placed)
        assert not rows["visitors"].matches(code[:-1], native, row["fields"])
        assert not rows["visitors"].matches(bytes([code[0]^1])+code[1:], native, row["fields"])
        if found[key] is not row:
            assert all(found[key][k] == value for k, value in row.items())

    if alternate:
        parent, = [pair for name, pair in fs.items() if "9from_iter" in name
                   and "8BTreeMap" in name and "UserDelegation" in name and len(pair[1][1]) == 402]
        o, fn = parent
        assert shared["helper"](t, 0x23b79b0, fn)["qualified"]
        ref, = [s for x, k, s, d in fn[2] if (x, k, d) == (0x23b7a83-0x23b79b0, 4, -4)]
        visit(BULK, rows["resolve"](fs, o, ref))
        return found, constants
    for a in (QUEUE, USERS):
        visit(a, rows["root"](fs, a))
    return found, constants


def collectors(t):
    out = []
    for start, width, reserve, move, copy in [
        (0x22c8230, 40, 0x22c8348, 0x22c8312, 0x22c836c),
        (0x22c7340, 56, 0x22c7463, 0x22c742c, 0x22c747c)
    ]:
        ops = shared["instructions"](t, start)
        assert ops[reserve-16].op_str == "ecx, 8"
        assert ops[reserve-11].op_str == f"r8d, {width:#x}"
        assert v.destination(ops[reserve]) == 0x231e050
        assert v.destination(ops[move]) == 0x64df568
        assert v.destination(ops[copy]) == 0x64df508
        mult = pow(width//8, -1, 1 << 64)
        constants = [int(q.op_str.split(", ")[1], 16) for q in ops.values() if q.mnemonic == "movabs"]
        assert constants == [mult, mult]
        branch, = [q for q in ops.values() if q.mnemonic == "jae"]
        assert branch.op_str == hex(move-3)
        assert ops[branch.address-3].op_str == "r13, rcx"
        assert ops[branch.address-6].op_str == "rcx, 1"
        # Compare floor(capacity / 2) with row counts recovered from byte lengths.
        for capacity in (2, 3, 64, 65, 66, 1025):
            for n in (capacity//2-1, capacity//2, capacity//2+1):
                count = ((n*width >> 3)*mult) % (1 << 64)
                assert count == n and (count >= capacity >> 1) == (n >= capacity//2)
        out.append([hex(start), width, hex(mult), hex(branch.address), hex(reserve)])
    return out


def drops(t):
    """Interpret the two NEG flag consumers, keeping the direct and GOT exits apart."""
    cases = (0, 1, 20, 64, 65, (2**63-1)//48, 2**63)
    traces = {}
    for start in (0x2303500, 0x277a530, 0x24ada40):
        ops = shared["instructions"](t, start)
        assert [ops[start+i].op_str for i in (0, 4, 7)] == [
            "rax, qword ptr [rdi + 0x18]", "rcx, rax", "rcx"]
        assert [ops[start+i].mnemonic for i in (0, 4, 7)] == ["mov", "mov", "neg"]
        routes = []
        for cap in cases:
            overflow, carry = cap == 1 << 63, cap != 0
            pc = start+10
            path = []
            while True:
                assert pc not in path and pc in ops
                path.append(pc)
                q = ops[pc]
                if q.mnemonic in ("ret", "jmp"):
                    break
                if q.mnemonic in ("jo", "jno", "jae", "jb"):
                    if {"jo": overflow, "jno": not overflow, "jae": not carry, "jb": carry}[q.mnemonic]:
                        pc = int(q.op_str, 16)
                        continue
                else:
                    assert q.mnemonic in ("add", "mov", "shl", "lea", "xor")
                pc += q.size
            args = [(ops[k].mnemonic, ops[k].op_str) for k in path[:-1]
                    if not ops[k].mnemonic.startswith("j")]
            if overflow:
                assert args == [("add", "rdi, 0x20")]
                assert q.bytes[0] == 233 and v.destination(q) == DROP
            elif carry:
                assert args == [("mov", "rdi, qword ptr [rdi + 0x20]"), ("shl", "rax, 4"),
                                ("lea", "rsi, [rax + rax*2]"), ("xor", "edx, edx")]
                assert q.bytes[:2] == b"\xff\x25" and v.destination(q) == 0x64df4a0
            else:
                assert not args and q.mnemonic == "ret"
            routes.append(dict(capacity=cap, path=[hex(x) for x in path],
                               release_bytes=cap*48 if cap and not overflow else None))
        assert {int(x, 16) for r in routes for x in r["path"]} == set(ops)-{start, start+4, start+7}
        traces[hex(start)] = routes
    return traces


def compare(t, folder):
    matched, constants = walk(t, folder/"growth")
    assert len(matched) == 35 and len(constants) == 7
    assert {a for a, r in matched.items() if not r["qualified"]} == {hex(DROP), hex(BULK)}
    assert (matched[hex(BULK)]["length"], matched[hex(BULK)]["target_length"]) == (2342, 2375)
    bulk, locations = walk(t, folder/"bulk", True)
    assert len(bulk) == 8 and all(r["qualified"] for r in bulk.values())
    assert constants.items() <= locations.items()
    assert len(locations) == 8
    location = {k: v for k, v in locations.items() if k not in constants}
    assert bulk[hex(BULK)]["definitions"] == matched[hex(BULK)]["definitions"]
    assert set(matched) & set(bulk) == {hex(DROP), "0x2823340", "0x277a530", hex(BULK)}
    for key in ("0x2823340", "0x277a530"):
        assert matched[key]["source"] == bulk[key]["source"]
        assert matched[key]["placed_sha256"] == bulk[key]["placed_sha256"]
    isolated = bulk[hex(DROP)]
    assert isolated["definitions"] == matched[hex(DROP)]["definitions"]
    assert isolated["qualified"] and len(isolated["fields"]) == 6
    assert list(location) == ["0x642fba8"]
    assert location["0x642fba8"]["line"] == 600 and location["0x642fba8"]["column"] == 48
    # Same unplaced code at two different cleanup addresses. The third copy is distinct.
    left, right, third = (matched[hex(a)] for a in (0x277a530, 0x24ada40, 0x2303500))
    assert left["source"] == right["source"] != third["source"]
    assert left["target_sha256"] != right["target_sha256"]
    assert not rows["visitors"].matches(bytes.fromhex(left["source"]), t.read(0x2303500, 44), left["fields"])
    assert len(matched["0x26c7130"]["definitions"]) == len(matched["0x26c83c0"]["definitions"]) == 2
    controls = {}
    baseline = rows["objects"](folder/"matched")
    for a, collect, length in [(QUEUE, 0x22c8230, 354), (USERS, 0x22c7340, 367)]:
        obj, fn = rows["root"](baseline, a)
        assert matched[hex(a)]["source"] == fn[1].hex()
        ref, = [s for _, _, s, _ in fn[2] if "9from_iter" in s.name]
        parent, vec = rows["resolve"](baseline, obj, ref)
        child = rows["resolve"](baseline, parent, vec[2][0][2])[1]
        assert len(child[1]) == length == matched[hex(collect)]["length"]-6
        controls[hex(collect)] = child[1].hex()
    return dict(bodies=matched, constants=constants, bulk=bulk, location=location,
                baseline_collectors=controls, paths=[rows["edges"](t, a) for a in (QUEUE, USERS)])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dirs", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    a, b = args.dirs
    assert a.resolve() != b.resolve()
    t = state.Target()
    m["imports"]()
    runpy.run_path(str(profile["prior"]/"check_rows.py"))["unwind_import"](t)
    data = compare(t, a)
    assert data == compare(t, b)
    data.update(sha256=state.SHA, collectors=collectors(t), drops=drops(t))
    blob = (json.dumps(data, sort_keys=True, separators=(",", ":"))+"\n").encode()
    path = HERE/"records.json"
    if args.write:
        path.write_bytes(blob)
    assert path.read_bytes() == blob
    print("node115", state.SHA, "two builds agree")
    print("records.json", sha(blob))
    group = []
    for key, r in data["bodies"].items():
        print(key, r["end"], r["length"], r.get("raw_equal", "-"), len(r["fields"]), r["qualified"])
        if r["qualified"]:
            group.append(r)
    print("qualified", len(group), "length", sum(r["length"] for r in group),
          "raw", sum(r["raw_equal"] for r in group), "fields", sum(len(r["fields"]) for r in group),
          "register calls", sum(len(r["indirect"]) for r in group))
    group = list(data["bulk"].values())
    print("bulk build")
    for key, r in data["bulk"].items():
        print(key, r["end"], r["length"], r["raw_equal"], len(r["fields"]))
    print("qualified", len(group), "length", sum(r["length"] for r in group),
          "raw", sum(r["raw_equal"] for r in group), "fields", sum(len(r["fields"]) for r in group),
          "register calls", sum(len(r["indirect"]) for r in group))
