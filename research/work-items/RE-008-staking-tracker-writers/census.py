"""Static node 115 CValidatorStakes writer comparison, RE-008 #3928."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREFIX = HERE.relative_to(ROOT).as_posix()
WINDOW_PREFIX = "node115-staking-tracker-writer-"
spec = importlib.util.spec_from_file_location(
    "visitors", ROOT / "research/work-items/RE-008-staking-byte-sequences/census.py")
visitors = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visitors)
sha, state = visitors.sha, visitors.state


def build_delta(records, bodies_sha, census_sha):
    src, ev = PREFIX + "/bodies.bin", PREFIX + "/census.json"
    windows = []
    for i, row in enumerate(records):
        a = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{a:x}", target="node115", component="staking",
            label=f"EpochTracker<CValidatorStakes> writer {row['writer']} ({a:#x})",
            start=a, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-a, body_sha256=row["source_body_sha256"]),
            source_kind="first-party clean-room rebuild", evidence=ev,
            boundary_basis="Full node 115 FDE with decoded caller, equal-length ThinLTO STT_FUNC and matching CFI",
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def instructions(t, a):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = t.read(a, t.fde[a]-a)
    decoded = {i.address: i for i in md.disasm(code, a)}
    assert sum(i.size for i in decoded.values()) == len(code)
    return decoded


JSON, MSG = 0x2753f90, 0x27541e0
# Caller FDE, stakes key instruction, direct call site, object size, field count.
CASES = {JSON: (0x2c79fa0, 0x2c79fef, 0x2c7a041, 586, 22),
         MSG: (0x2cea160, 0x2cea200, 0x2cea227, 921, 24)}
CHILDREN = {0x274c9c0: "EpochValues", 0x276fba0: "CValidatorStakes",
            0x276fdd0: "CValidatorStakes"}
KEYS = {0x5f6e0c: b"epoch_values", 0x5f6d51: b"initial_round", 0x5f6d5e: b"round_to_val",
        0x5f6e18: b"current", 0x5f6e1f: b"period", 0x5f6e25: b"n_keep", 0x5f6e2b: b"current_round"}
CALLS = {**CHILDREN, 0x26077c0: "serialize_key", 0x282d950: "SerializeStruct$GT$3end",
         0x25b9d40: "serialize_entry", 0x2590810: "serialize_entry", 0x25b0f10: "serialize_entry",
         0x231e050: "do_reserve_and_handle", 0x25e7670: "write_map_len",
         0x25e7940: "write_array_len", 0x25e8750: "write_str",
         0x25e9c70: "write_uint", 0x21f7460: "collect_seq"}
GOT = {0x64e0b08: ("Error6syntax", 0x5c54800), 0x64df730: ("panicking5panic", 0x1680e60),
       0x64df520: ("panic_const_add_overflow", 0x1681da0)}


def load(folder):
    objs = [state.Obj(f) for f in sorted((folder/"target/x86_64-unknown-linux-gnu/release/deps").glob(
        "staking_record_writers-*.staking_record_writers*.rcgu.o"))]
    funcs, definitions = {}, {}
    for obj in objs:
        for s in obj.st.iter_symbols():
            if s.name and isinstance(s["st_shndx"], int):
                definitions[s.name] = obj, s
        for fn in obj.funcs:
            label = fn[0]
            if "9serialize17h" in label and "EpochTracker" in label:
                size = len(fn[1])
                if size in (586, 921, 930):
                    assert size not in funcs and fn[4] == 0
                    funcs[size] = obj, fn
    return funcs, definitions


def data_ref(t, dst, obj, s, defs):
    if not obj.referent(s, 0):
        obj, s = defs[s.name]
    i, p, n = obj.referent(s, 0)
    data = obj.bytes(i)[p:p+n]
    if dst in (0x6433bb0, 0x643b6d0):
        # Rust panic Location. Resolve the file reference in both images.
        kind, file, add = obj.relocs[i][p]
        assert kind == 1 and n == 24 and data[16:] == t.read(dst+16, 8)
        j, pos, _ = obj.referent(file, add)
        src = obj.bytes(j)[pos:pos+int.from_bytes(data[8:16], "little")]
        native = t.read(t.rel[dst], int.from_bytes(t.read(dst+8, 8), "little"))
        assert src.endswith(b"/src/ser.rs") and native.endswith(b"/serde_json/src/ser.rs")
        return dict(location_words=data[16:].hex(),
                    target_path_length=len(native), suffix="src/ser.rs")
    assert data and data == t.read(dst, n)
    if dst in KEYS:
        assert KEYS[dst] == data
    else:
        assert dst == 0x5f2167 and data.startswith(b"internal error")
    return dict(data=data.decode())


def compare(t, a, built, offset):
    funcs, defs = built
    parent, key, site, size, count = CASES[a]
    caller = instructions(t, parent)
    assert caller[key].mnemonic == "lea" and visitors.rel(t, key+3) == 0x60cb4b
    assert t.read(0x60cb4b, 6) == b"stakes" and caller[key+(10 if a == JSON else 7)].bytes == bytes.fromhex("ba06000000")
    assert caller[site].bytes[0] == 0xe8 and visitors.rel(t, site+1) == a
    obj, (sym, body, fields, section, _) = funcs[size]
    assert len(body) == t.fde[a]-a and t.read(t.fde[a], 1) == b"\xcc"
    target = t.read(a, size)
    ops = instructions(t, a)
    operands = {i.address+i.size-4-a: i for i in ops.values()
                if i.mnemonic == "call" or "rip" in i.op_str}
    assert set(operands) == {f[0] for f in fields} and len(fields) == count
    masks, refs, bindings = [], [], {}
    for x, k, s, add in fields:
        op = operands[x]
        assert add == -4 and body[x:x+4] == bytes(4)
        dst = visitors.rel(t, a+x)
        ref = dict(site=hex(op.address), instruction=op.bytes.hex(), destination=hex(dst))
        if k == 2:
            assert op.mnemonic == "lea" and "rip" in op.op_str
            ref.update(data_ref(t, dst, obj, s, defs))
        else:
            assert op.mnemonic == "call" and bindings.setdefault(s.name, dst) == dst
            if k == 9:
                role, callee = GOT[dst]
                assert "rip" in op.op_str and t.rel[dst] == callee
                ref.update(resolved=hex(callee))
            else:
                assert k == 4 and op.bytes[0] == 0xe8
                role, callee = CALLS[dst], dst
            assert role in s.name and callee in t.fde
            length = t.fde[callee]-callee
            emitted = defs[s.name][1]["st_size"] if s.name in defs else None
            ref.update(symbol=s.name, native_size=length, compiled_size=emitted)
            if dst in CHILDREN:
                child, symbol = defs[s.name]
                fn, = [f for f in child.funcs if f[0] == symbol.name]
                assert length == emitted == len(fn[1])
                child_masks = [dict(offset=y) for y, kind, _, _ in fn[2] if kind in (2, 4, 9)]
                assert len(child_masks) == len(fn[2])
                assert visitors.matches(fn[1], t.read(dst, length), child_masks)
                ref.update(child_sha=sha(fn[1]), child_masks=child_masks)
        refs.append(ref)
        masks.append(dict(offset=x, width=4, kind=k, addend=add))
    eq = visitors.matches
    assert eq(body, target, masks)
    assert not eq(body[:-1], target, masks) and not eq(body, t.read(a+1, size), masks)
    assert not eq(bytes([body[0]^1])+body[1:], target, masks)
    for m in masks:
        assert not eq(body, target, [r for r in masks if r != m])
    return dict(start=a, end=t.fde[a], writer="JSON" if a == JSON else "MessagePack",
                caller=hex(parent), site=hex(site), symbol=sym, source_offset=offset,
                raw_equal=sum(x == y for x, y in zip(body, target)),
                source_body_sha256=sha(body), target_body_sha256=sha(target),
                unwind=visitors.unwind(t, a, obj, section), relocations=masks, references=refs)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("run with assertions enabled")
    t = state.Target()
    print("node115", sha(t.raw))
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
          "capstone", capstone.__version__)
    first, second, bad = map(load, args.builds)
    assert first[0].keys() == second[0].keys() == {586, 921}
    assert bad[0].keys() == {586, 930}
    rows, data = [], bytearray()
    for a in CASES:
        row = compare(t, a, first, len(data))
        assert row == compare(t, a, second, len(data))
        body = first[0][row["end"]-a][1][1]
        primitive = bad[0][586 if a == JSON else 930][1][1]
        assert (body == primitive) == (a == JSON)
        row.update(primitive_size=len(primitive), primitive_sha=sha(primitive))
        print(f"{a:#x}..{t.fde[a]:#x} {row['writer']} raw={row['raw_equal']}/{len(body)} "
              f"fields={len(row['relocations'])} outside_diff=0 cfi={len(row['unwind']['cfi'])//2} "
              f"primitive={len(primitive)}")
        rows.append(row)
        data.extend(body)
    assert {int(r["destination"], 16) for row in rows for r in row["references"]} == (
        CALLS.keys() | KEYS.keys() | GOT.keys() | {0x6433bb0, 0x643b6d0, 0x5f2167})
    doc = json.dumps(dict(target_sha256=state.SHA, records=rows), indent=2, sort_keys=True) + "\n"
    for name, content in [("bodies.bin", data), ("census.json", doc.encode())]:
        if args.write:
            (HERE/name).write_bytes(content)
        assert (HERE/name).read_bytes() == content
        print(name, sha(content))
    print("PASS two builds, child bindings, primitive control, truncation, shift, opcode flip, missing masks")


if __name__ == "__main__":
    main()
