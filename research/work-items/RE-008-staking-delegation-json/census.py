"""RE-008 #3928. Follow the Delegations pretty JSON path in two Rust builds."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "snapshot", HERE.parent / "RE-008-staking-json-state/census.py")
snap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(snap)
state, sha = snap.state, snap.sha
instructions, rel, matches = snap.tracker.instructions, snap.visitors.rel, snap.visitors.matches
WINDOW_PREFIX = "node115-staking-delegation-json-"
OUTER, INNER, USER = 0x2565f90, 0x2551520, 0x2c78f10
# Target address, size, call to next path element, PC32/PLT32/GOTPCREL counts.
PATH = ((0x2c795a0, 573, 0x2c79606, (4, 6, 4)),
        (0x25abc40, 346, 0x25abd48, (2, 3, 1)),
        (OUTER, 2126, 0x256646f, (2, 19, 3)),
        (INNER, 1886, 0x255190d, (2, 19, 3)),
        (USER, 701, None, (6, 8, 4)))
CALLS = {0x231e050: "do_reserve_and_handle", 0x26077c0: "serialize_key",
         0x25abc40: "serialize_entry", 0x25995d0: "serialize_entry",
         OUTER: "collect_seq", INNER: "collect_seq", USER: "UserDelegation",
         0x2385b20: "tree_next", 0x23876e0: "tree_next", 0x2630fd0: "serialize_raw",
         0x2506190: "collect_str", 0x2597070: "serialize_entry"}
KEYS = {0x60eaa1: "user_to_delegations", 0x60ccd2: "validator_to_state",
        0x60c480: "t", 0x60d26c: "w"}


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    src, ev = prefix + "/bodies.bin", prefix + "/census.json"
    windows = []
    for i, row in enumerate(records):
        a = row["start"]
        if a not in (USER, OUTER):
            continue
        generic = a == OUTER
        windows.append(dict(
            id=WINDOW_PREFIX + f"{a:x}", target="node115",
            component="foundation" if generic else "staking",
            **({"dependency": "vendored-crates"} if generic else {}),
            label=("serde_json 1.0.154 pretty collect_seq over nested user delegations"
                   if generic else "UserDelegation pretty JSON writer (t, w)"),
            start=a, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-a, body_sha256=row["source_body_sha256"]),
            source_kind="published-crate rebuild" if generic else "first-party clean-room rebuild",
            evidence=ev, boundary_basis="Full #115 FDE, Delegations caller chain, ThinLTO STT_FUNC and equal CFI",
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def child(funcs, obj, sym):
    if sym.name:
        return funcs[sym.name]
    f, = [f for f in obj.funcs if f[3] == sym["st_shndx"] and f[4] == 0]
    return obj, f


def compare(t, built):
    funcs, defs = built
    obj, fn = snap.function(funcs, "Delegations")
    records, data, keys = [], bytearray(), {}
    for index, (a, n, site, counts) in enumerate(PATH):
        name, body, fields, section, pos = fn
        native = t.read(a, n)
        assert pos == 0 and len(body) == n and t.fde[a] == a+n and t.read(a+n, 1) == b"\xcc"
        assert Counter(k for _, k, *_ in fields) == dict(zip((2, 4, 9), counts))
        masks = snap.masks(fields, body)
        assert matches(body, native, masks)
        assert not matches(body[:-1], native, masks)
        for shift in (-1, 1):
            assert not matches(body, t.read(a+shift, n), masks)
        for m in masks:
            assert not matches(body, native, [r for r in masks if r != m])
        masked = {i for m in masks for i in range(m["offset"], m["offset"]+4)}
        for i in set(range(n)) - masked:
            assert not matches(body[:i] + bytes([body[i]^1]) + body[i+1:], native, masks)
        ops = instructions(t, a)
        operands = {i.address+i.size-4-a: i for i in ops.values()
                    if "rip" in i.op_str or (i.mnemonic == "call" and i.bytes[0] == 232)}
        assert sorted(operands) == [x for x, *_ in fields]
        registers = [i for i in ops.values() if i.mnemonic == "call" and
                     "rip" not in i.op_str and i.bytes[0] != 232]
        refs, following = [], None
        for x, k, sym, _ in fields:
            op, dst = operands[x], rel(t, a+x)
            r = dict(site=hex(op.address), instruction=op.bytes.hex(), destination=hex(dst))
            refs.append(r)
            if k == 2:
                assert op.mnemonic == "lea"
                if dst in (0x6433900, 0x64338d0):
                    # Same serde_json src/ser.rs Location format as the snapshot.
                    source, s = (obj, sym) if obj.referent(sym, 0) else defs[sym.name]
                    j, p, size = source.referent(s, 0)
                    location = source.bytes(j)[p:p+24]
                    assert size in (0, 24) and location[16:] == t.read(dst+16, 8)
                    kind, file, add = source.relocs[j][p]
                    h, q, _ = source.referent(file, add)
                    assert kind == 1 and source.bytes(h)[q:q+int.from_bytes(location[8:16], "little")].endswith(b"/src/ser.rs")
                    assert t.read(t.rel[dst], int.from_bytes(t.read(dst+8, 8), "little")).endswith(b"/serde_json/src/ser.rs")
                    r.update(location=location[16:].hex(), suffix="src/ser.rs")
                else:
                    r.update(snap.data(t, obj, sym, defs, dst))
                if dst in KEYS:
                    keys[dst] = r["literal"]
                continue
            if k == 9:
                if dst == 0x64df508:
                    assert sym.name == "memcpy" and op.mnemonic == "mov"
                    reg = op.op_str.split(",")[0]
                    assert len(registers) == (5 if a in (OUTER, INNER) else 1)
                    assert all(i.op_str == reg and i.address > op.address for i in registers)
                    r.update(symbol="memcpy", register_calls=[hex(i.address) for i in registers],
                             **snap.check_memcpy(t, dst))
                else:
                    role, address = snap.GOT[dst]
                    assert op.mnemonic == "call" and role in sym.name
                    assert t.rel[dst] == address and address in t.fde
                    r.update(symbol=sym.name, resolved=hex(address))
                continue
            assert op.bytes[0] == 232 and dst in t.fde
            callee = child(funcs, obj, sym)
            symbol, raw, relocations, *_ = callee[1]
            size = t.fde[dst]-dst
            assert CALLS[dst] in symbol
            qualified = len(raw) == size and matches(raw, t.read(dst, size), snap.masks(relocations, raw))
            r.update(symbol=symbol, compiled_size=len(raw), native_size=size,
                     qualified=qualified, child_sha256=sha(raw))
            if op.address == site:
                assert qualified and dst == PATH[index+1][0]
                following = callee
            if dst in (0x2385b20, 0x23876e0):
                assert raw == b"\xe9" + bytes(4)
                (off, kind, target, add), = relocations
                assert (off, kind, add) == (1, 4, -4)
                tree = child(funcs, callee[0], target)[1]
                assert "btree..map..Iter" in tree[0]
                r.update(jump_symbol=tree[0], jump_size=len(tree[1]))
        records.append(dict(start=a, end=a+n, symbol=name, source_offset=len(data),
                            target_body_sha256=sha(native), source_body_sha256=sha(body),
                            raw_equal=sum(x == y for x, y in zip(body, native)),
                            unwind=snap.unwind(t, a, obj, section), relocations=masks, references=refs))
        data.extend(body)
        if site is not None:
            obj, fn = following
    assert keys == KEYS
    assert fn[0] == snap.function(funcs, "UserDelegation")[1][0]
    return records, data


def alternatives(t, funcs):
    # Ignore the incoming edge temporarily. How many other payloads fit the code?
    result = []
    for addr, call, expected in ((0x25abc40, 0x25abd48, [1886, 2126]),
                                 (INNER, 0x255190d, [701, 748, 809])):
        native = t.read(addr, t.fde[addr]-addr)
        sizes = []
        for obj, (_, raw, fields, *_) in funcs.values():
            if len(raw) != len(native) or not matches(raw, native, snap.masks(fields, raw)):
                continue
            sym, = [s for x, k, s, _ in fields if x == call+1-addr and k == 4]
            sizes.append(len(child(funcs, obj, sym)[1][1]))
        assert sorted(sizes) == expected
        dst = rel(t, call+1)
        assert sizes.count(t.fde[dst]-dst) == 1
        result.append((hex(addr), expected, t.fde[dst]-dst))
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("enable assertions")
    t = state.Target()
    assert sha(t.raw) == state.SHA
    print("node115", state.SHA)
    for parent, site, dst in [(0x2c79fa0, 0x2c7a100, 0x2ce58c0),
                              (0x2ce58c0, 0x2ce591a, 0x2c795a0)]:
        assert instructions(t, parent)[site].bytes[0] == 232 and rel(t, site+1) == dst
    assert rel(t, 0x2ce58d7) == 0x60cb97 and t.read(0x60cb97, 11) == b"delegations"
    assert instructions(t, USER)[0x2c78f86].op_str == "r12, [rbx + 8]"
    assert instructions(t, USER)[0x2c78ff3].op_str == "rcx, rbx"
    first, second, control = map(snap.load, args.builds)
    rows, bodies = compare(t, first)
    assert (rows, bodies) == compare(t, second)
    variants = alternatives(t, first[0])
    assert variants == alternatives(t, second[0])
    print("body-only candidates by child extent and actual child", variants)
    # Follow both edges in the unchanged snapshot model.
    obj, fn = snap.function(control[0], "Delegations")
    for a, _, site, _ in PATH[:2]:
        sym, = [s for x, k, s, _ in fn[2] if x == site+1-a and k == 4]
        obj, fn = child(control[0], obj, sym)
    assert "collect_seq" in fn[0] and len(fn[1]) == 2672
    print("control outer collector", len(fn[1]), sha(fn[1]))
    bad = snap.function(control[0], "UserDelegation")[1][1]
    assert len(bad) == 836
    assert not any(len(f[1]) == 2126 and matches(f[1], t.read(OUTER, 2126), snap.masks(f[2], f[1]))
                   for obj, f in control[0].values())
    print("control UserDelegation", len(bad), sha(bad), "no outer match")
    for r in rows:
        n, fields = r["end"]-r["start"], len(r["relocations"])
        print(f"{r['start']:#x}..{r['end']:#x} raw={r['raw_equal']}/{n} fields={fields} "
              f"outside_equal={n-4*fields} CFI={len(r['unwind']['cfi'])//2}",
              "new" if r["start"] in (USER, OUTER) else "control")
        for ref in r["references"]:
            if ref.get("qualified") is False:
                print("  gap", ref["destination"], ref["compiled_size"], "/", ref["native_size"])
    doc = json.dumps(dict(target_sha256=state.SHA, records=rows), indent=2, sort_keys=True) + "\n"
    for name, content in (("bodies.bin", bodies), ("census.json", doc.encode())):
        if args.write:
            (HERE/name).write_bytes(content)
        assert (HERE/name).read_bytes() == content
        print(name, sha(content))
    print("PASS two builds, CIE/CFI, keys, +/-1, truncation, each mask omitted, every unmasked bit-zero flip")


if __name__ == "__main__":
    main()
