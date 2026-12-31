"""RE-008 #3928. Verify both paths from CStaking, following actual object symbols."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "delegation", ROOT / "research/work-items/RE-008-staking-delegation-json/census.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
snap, sha, matches = base.snap, base.sha, base.matches
WINDOW_PREFIX = "node115-staking-retired-votes-"
RETIRED, HVS = 0x2c7ade0, 0x25408c0
# Each parent has exactly one rel32 to its successor in this path.
PATHS = {
    RETIRED: [0x2c79fa0, 0x2ce5880, 0x25a22e0, 0x2573380, RETIRED],
    HVS: [0x2c79fa0, 0x2ce5610, 0x28a6760, 0x25a1d60, 0x2530ef0,
          0x28a2580, 0x25a1c00, 0x257d0e0, 0x289d710, 0x25aeec0, HVS],
}
ROLES = {**base.CALLS, 0x25b0f10: "serialize_entry", 0x238a560: "tree_next",
         0x2317660: "extend_from_slice", 0x25ff9e0: "array_value"}


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    code, evidence = path + "/bodies.bin", path + "/census.json"
    windows = []
    for i, row in enumerate(records):
        a = row["start"]
        assert a in PATHS
        dep = a == HVS
        windows.append(dict(
            id=WINDOW_PREFIX + f"{a:x}", target="node115",
            component="foundation" if dep else "staking",
            **({"dependency": "vendored-crates"} if dep else {}),
            label=("serde_json pretty collect_seq for ValueState.hvs in CStaking.jvt"
                   if dep else "RetiredSigner pretty JSON (validator, last_epoch_round)"),
            start=a, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=code, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-a, body_sha256=row["source_body_sha256"]),
            source_kind="published-crate rebuild" if dep else "first-party clean-room rebuild",
            evidence=evidence, boundary_basis="Complete node 115 FDE, CStaking PLT32 path, ThinLTO STT_FUNC and CFI",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def follow(t, funcs, path):
    obj, fn = snap.function(funcs, "CStaking")
    edges = []
    for a, dest in zip(path, path[1:]):
        name, body, fields, _, pos = fn
        native = t.read(a, t.fde[a]-a)
        masks = snap.masks(fields, body)
        assert not pos and matches(body, native, masks)
        op, = [op for op in base.instructions(t, a).values()
               if op.bytes[0] in (232, 233) and base.rel(t, op.address+1) == dest]
        s, = [sym for x, k, sym, _ in fields if k == 4 and x == op.address+1-a]
        obj, fn = base.child(funcs, obj, s)
        edges.append(dict(start=a, end=t.fde[a], symbol=name, source_sha256=sha(body),
                          native_sha256=sha(native), site=hex(op.address), bytes=op.bytes.hex(),
                          destination=hex(dest), target_symbol=fn[0], relocations=masks))
    return obj, fn, edges


def reference(t, obj, funcs, defs, sym, kind, op):
    dst = base.rel(t, op.address + op.size - 4)
    r = dict(site=hex(op.address), instruction=op.bytes.hex(), destination=hex(dst))
    if kind == 2:
        assert op.mnemonic == "lea"
        if dst == 0x64338d0:
            source, s = (obj, sym) if obj.referent(sym, 0) else defs[sym.name]
            i, p, n = source.referent(s, 0)
            loc = source.bytes(i)[p:p+24]
            assert n in (0, 24) and t.read(dst+16, 8) == loc[16:]
            k, file, add = source.relocs[i][p]
            j, q, _ = source.referent(file, add)
            assert k == 1 and source.bytes(j)[q:q+int.from_bytes(loc[8:16], "little")].endswith(b"/src/ser.rs")
            assert t.read(t.rel[dst], int.from_bytes(t.read(dst+8, 8), "little")).endswith(b"/serde_json/src/ser.rs")
            r.update(location=loc[16:].hex(), suffix="src/ser.rs")
        else:
            r.update(snap.data(t, obj, sym, defs, dst))
    elif kind == 9:
        if dst == 0x64df508:
            assert sym.name == "memcpy" and op.mnemonic in ("call", "mov")
            r.update(symbol=sym.name, **snap.check_memcpy(t, dst))
        else:
            role, addr = snap.GOT[dst]
            assert op.mnemonic == "call" and role in sym.name and t.rel[dst] == addr and addr in t.fde
            r.update(symbol=sym.name, resolved=hex(addr))
    else:
        assert op.bytes[0] == 232 and kind == 4
        sub, (name, raw, fields, _, _) = base.child(funcs, obj, sym)
        assert ROLES[dst] in name
        n = t.fde[dst]-dst
        ok = len(raw) == n and matches(raw, t.read(dst, n), snap.masks(fields, raw))
        r.update(symbol=name, compiled_size=len(raw), native_size=n, qualified=ok, child_sha256=sha(raw))
        if dst == 0x238a560:
            (off, k, target, add), = fields
            assert raw == b"\xe9" + bytes(4) and (off, k, add) == (1, 4, -4)
            tree = base.child(funcs, sub, target)[1]
            assert "btree..map..Iter" in tree[0]
            r.update(jump_symbol=tree[0], jump_size=len(tree[1]), jump_sha256=sha(tree[1]))
    return r


def compare(t, built):
    funcs, defs = built
    rows, data = [], bytearray()
    for a, path in PATHS.items():
        obj, fn, edges = follow(t, funcs, path)
        name, body, fields, section, pos = fn
        n, counts = (707, (6, 8, 4)) if a == RETIRED else (800, (4, 10, 2))
        assert pos == 0 and len(body) == n and t.fde[a] == a+n
        if a == RETIRED:
            assert t.read(a+n, 1) == b"\xcc"
        else:
            assert a+n in t.fde and t.read(a+n-2, 2) == b"\x0f\x0b"
        assert Counter(k for _, k, *_ in fields) == dict(zip((2, 4, 9), counts))
        native, masks = t.read(a, n), snap.masks(fields, body)
        assert matches(body, native, masks) and not matches(body[:-1], native, masks)
        for shift in (-1, 1):
            assert not matches(body, t.read(a+shift, n), masks)
        for mask in masks:
            assert not matches(body, native, [m for m in masks if m != mask])
        masked = {i for m in masks for i in range(m["offset"], m["offset"]+4)}
        for i in set(range(n)) - masked:
            assert not matches(body[:i]+bytes([body[i]^1])+body[i+1:], native, masks)
        ops = base.instructions(t, a)
        operands = {i.address+i.size-4-a: i for i in ops.values()
                    if "rip" in i.op_str or i.bytes[0] == 232}
        assert sorted(operands) == [x for x, *_ in fields]
        refs = [reference(t, obj, funcs, defs, sym, k, operands[x]) for x, k, sym, _ in fields]
        indirect = [i for i in ops.values() if i.mnemonic == "call" and
                    "rip" not in i.op_str and i.bytes[0] != 232]
        if a == RETIRED:
            assert name == snap.function(funcs, "RetiredSigner")[1][0]
            assert [r["literal"] for r in refs if "literal" in r][:2] == ["validator", "last_epoch_round"]
            assert ops[0x2c7ae52].op_str == "rdx, [rbx + 8]" and ops[0x2c7aeca].op_str == "rcx, rbx"
            assert len(indirect) == 1 and indirect[0].address == 0x2c7af78
            assert indirect[0].op_str == ops[0x2c7af52].op_str.split(",")[0]
        else:
            assert "collect_seq" in name and not indirect and "ValueState" in edges[-2]["symbol"]
            assert base.rel(t, 0x289d795) == 0x5ff719 and t.read(0x5ff719, 3) == b"hvs"
        rows.append(dict(start=a, end=a+n, symbol=name, source_offset=len(data), path=edges,
                         target_body_sha256=sha(native), source_body_sha256=sha(body),
                         raw_equal=sum(x == y for x, y in zip(body, native)), references=refs,
                         indirect=[hex(i.address) for i in indirect], relocations=masks,
                         unwind=snap.unwind(t, a, obj, section)))
        data.extend(body)
    return rows, data


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("builds", nargs=3, type=Path)
    cli.add_argument("--write", action="store_true")
    args = cli.parse_args()
    if not __debug__:
        raise RuntimeError("enable assertions")
    t = snap.state.Target()
    assert sha(t.raw) == snap.state.SHA
    print("node115", snap.state.SHA)
    first, second, control = map(snap.load, args.builds)
    rows, data = compare(t, first)
    assert (rows, data) == compare(t, second)
    _, fn, _ = follow(t, control[0], PATHS[RETIRED])
    assert "RetiredSigner" in fn[0] and len(fn[1]) == 770
    print("Round control", len(fn[1]), sha(fn[1]))
    _, other, _ = follow(t, control[0], PATHS[HVS])
    assert other[1] == data[707:] and snap.masks(other[2], other[1]) == rows[1]["relocations"]
    print("unchanged hvs collector in Round control")
    for row in rows:
        a, n = row["start"], row["end"]-row["start"]
        print("path", " ".join(hex(e["start"]) for e in row["path"]), hex(a))
        fields = len(row["relocations"])
        print(f"{a:#x}..{a+n:#x} raw={row['raw_equal']}/{n} fields={fields} "
              f"outside_equal={n-4*fields} CFI={len(row['unwind']['cfi'])//2}")
        for ref in row["references"]:
            if ref.get("qualified") is False:
                print(" gap", ref["site"], ref["destination"], ref["compiled_size"],
                      "/", ref["native_size"], "jump size", ref.get("jump_size", "-"))
    doc = json.dumps(dict(target_sha256=snap.state.SHA, records=rows), indent=2, sort_keys=True) + "\n"
    for name, content in (("bodies.bin", data), ("census.json", doc.encode())):
        if args.write:
            (HERE/name).write_bytes(content)
        assert (HERE/name).read_bytes() == content
        print(name, sha(content))
    print("PASS two builds, CIE/CFI, +/-1, truncation, single suppressed masks, unmasked low-bit flips")


if __name__ == "__main__":
    main()
