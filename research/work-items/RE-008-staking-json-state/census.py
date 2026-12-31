"""RE-008 #3928. Static CStaking comparison against Linux x86-64 node 115."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import subprocess
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "tracker", HERE.parent / "RE-008-staking-tracker-writers/census.py")
tracker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tracker)
state, sha, visitors = tracker.state, tracker.sha, tracker.visitors
# start, size, PC32 / PLT32 / GOTPCREL counts, decoded direct path from CStaking
CASES = {
    "CStaking": (0x2c79fa0, 1219, (17, 30, 3), [(0x2ce52e0, 0x2ce533a)]),
    "Proposal": (0x241d1b0, 594, (9, 11, 3), [
        (0x2c79fa0, 0x2c7a118), (0x2ce5bb0, 0x2ce5bc4),
        (0x25b0a40, 0x25b0b54), (0x25361e0, 0x25365dd)]),
    "CValidatorState": (0x2c7b260, 780, (8, 11, 4), [
        (0x2c79fa0, 0x2c7a332), (0x2ce4d40, 0x2ce4d54),
        (0x25ac230, 0x25ac344), (0x252dd90, 0x252e17d)]),
}
GOT = {**tracker.GOT, 0x64df848: ("panic_const_sub_overflow", 0x1681e40)}
WINDOW_PREFIX = "node115-staking-json-state-"


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    src, ev = prefix + "/bodies.bin", prefix + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start, end = row["start"], row["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="staking",
            label=f"{row['record']} pretty JSON writer in CStaking ({start:#x})",
            start=start, end=end, target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"], length=end-start,
                        body_sha256=row["source_body_sha256"]),
            source_kind="first-party clean-room rebuild", evidence=ev,
            boundary_basis="Complete node 115 FDE, c_staking call chain, equal-length ThinLTO STT_FUNC and matching CFI",
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def load(folder):
    deps = folder / "target/x86_64-unknown-linux-gnu/release/deps"
    objects = []
    for path in sorted(deps.glob("trading_state_encoders_bin-*.*.rcgu.o")):
        with path.open("rb") as f:
            if f.read(4) == b"\x7fELF":
                objects.append(state.Obj(path))
    funcs = {fn[0]: (obj, fn) for obj in objects for fn in obj.funcs}
    defs = {s.name: (obj, s) for obj in objects for s in obj.st.iter_symbols()
            if s.name and isinstance(s["st_shndx"], int)}
    return funcs, defs


def function(funcs, record):
    root, = [pair for name, pair in funcs.items() if ".." + record + "$GT$9serialize17h" in name]
    return root


def check_memcpy(t, dst):
    offset, size = t.sec[".rela.dyn"][1:3]
    rows = struct.iter_unpack("<QQq", t.raw[offset:offset+size])
    (_, info, add), = [r for r in rows if r[0] == dst]
    assert (info & 0xffffffff, add) == (6, 0)
    index = info >> 32
    name, = struct.unpack_from("<I", t.raw, t.sec[".dynsym"][1] + index*24)
    assert t.read(t.sec[".dynstr"][0] + name, 7) == b"memcpy\0"
    return dict(dynamic_symbol=index, relocation="R_X86_64_GLOB_DAT")


def data(t, obj, symbol, defs, addr):
    if not obj.referent(symbol, 0):
        obj, symbol = defs[symbol.name]
    i, p, n = obj.referent(symbol, 0)
    if not n:
        assert symbol["st_info"]["type"] == "STT_SECTION" and p == 0
        n = len(obj.bytes(i))
    literal = obj.bytes(i)[p:p+n]
    if addr in (0x6433bb0, 0x644f200, 0x64301a8, 0x644f1e8):
        kind, file, add = obj.relocs[i][p]
        assert kind == 1 and n == 24 and literal[16:] == t.read(addr+16, 8)
        j, pos, _ = obj.referent(file, add)
        src = obj.bytes(j)[pos:pos+int.from_bytes(literal[8:16], "little")]
        native = t.read(t.rel[addr], int.from_bytes(t.read(addr+8, 8), "little"))
        assert src.endswith(b"/src/ser.rs") and native.endswith(b"/serde_json/src/ser.rs")
        return dict(location=literal[16:].hex(), suffix="src/ser.rs", native_length=len(native))
    assert n and literal == t.read(addr, n)
    return dict(literal=literal.decode())


def masks(fields, body):
    rows = []
    for x, k, _, add in fields:
        assert k in (2, 4, 9) and add == -4 and body[x:x+4] == bytes(4)
        rows.append(dict(offset=x, kind=k, addend=add, width=4))
    return rows


def unwind(t, start, obj, section):
    result = visitors.unwind(t, start, obj, section)
    assert result["lsda"] is None
    # Both FDEs store an unsigned backward distance at FDE+4.
    fde = int(result["fde"], 16)
    cie = fde + 4 - int.from_bytes(t.read(fde+4, 4), "little")
    native = t.read(cie, 4 + int.from_bytes(t.read(cie, 4), "little"))
    eh, = [i for i, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    loc, = [p for p, (k, sym, add) in obj.relocs[eh].items()
            if k == 2 and sym["st_shndx"] == section and add == 0]
    raw = obj.bytes(eh)
    offset = loc - 4 - struct.unpack_from("<I", raw, loc-4)[0]
    assert 0 <= offset < loc-8
    size = 4 + struct.unpack_from("<I", raw, offset)[0]
    assert not any(offset <= p < offset+size for p in obj.relocs[eh])
    assert native == raw[offset:offset+size] and size == 24
    assert cie == 0xca6ed8 and native[4:12] == bytes(4) + b"\x01zR\0"
    result.update(cie=hex(cie), cie_bytes=native.hex())
    return result


def compare(t, built, record, offset):
    funcs, defs = built
    obj, (symbol, body, fields, section, pos) = function(funcs, record)
    start, size, counts, path = CASES[record]
    end = start + size
    assert pos == 0 and t.fde[start] == end and len(body) == size
    assert t.read(end, 1) == b"\xcc"
    edges = []
    for (parent, site), (dest, _) in zip(path, path[1:] + [(start, None)]):
        op = tracker.instructions(t, parent)[site]
        assert op.bytes[0] in (232, 233) and visitors.rel(t, site+1) == dest
        edges.append(dict(parent=hex(parent), site=hex(site), opcode=op.bytes.hex(), dest=hex(dest)))
    if record == "CStaking":
        caller = tracker.instructions(t, path[0][0])
        assert caller[0x2ce52f4].mnemonic == "lea" and visitors.rel(t, 0x2ce52f7) == 0x60cd82
        assert t.read(0x60cd82, 9) == b"c_staking" and caller[0x2ce52fb].op_str == "edx, 9"
    native = t.read(start, len(body))
    ops = tracker.instructions(t, start)
    operands = {i.address + i.size - 4 - start: i for i in ops.values()
                if (i.mnemonic == "call" and i.bytes[0] == 232) or "rip" in i.op_str}
    indirect = [i.address for i in ops.values() if i.mnemonic == "call" and
                "rip" not in i.op_str and i.bytes[0] != 232]
    assert indirect == ([0x2c7b450] if record == "CValidatorState" else [])
    assert sorted(operands) == [x for x, *_ in fields]
    assert Counter(k for _, k, *_ in fields) == dict(zip((2, 4, 9), counts))
    relocations = masks(fields, body)
    equal = visitors.matches
    assert equal(body, native, relocations)
    assert not equal(body[:-1], native, relocations)
    assert not equal(body, t.read(start+1, len(body)), relocations)
    assert not equal(bytes([body[0]^1])+body[1:], native, relocations)
    for m in relocations:
        assert not equal(body, native, [r for r in relocations if r != m])

    refs, keys, bindings = [], [], {}
    for x, k, sym, _ in fields:
        op = operands[x]
        dst = visitors.rel(t, start+x)
        ref = dict(site=hex(op.address), instruction=op.bytes.hex(), destination=hex(dst))
        refs.append(ref)
        if k == 2:
            assert op.mnemonic == "lea" and "rip" in op.op_str
            ref.update(data(t, obj, sym, defs, dst))
            if "literal" in ref and dst not in (0x5f2167, 0x60f741):
                keys.append((dst, ref["literal"]))
            continue
        if dst != 0x64df508:
            assert op.mnemonic == "call"
        if k == 9:
            if dst == 0x64df508:
                assert sym.name == "memcpy" and op.mnemonic == "mov"
                assert op.op_str.startswith("rbp, qword ptr [rip")
                assert ops[0x2c7b450].bytes == bytes.fromhex("ffd5")
                ref["register_call"] = "0x2c7b450"
                ref.update(symbol=sym.name, **check_memcpy(t, dst))
                continue
            role, address = GOT[dst]
            assert role in sym.name and "rip" in op.op_str and t.rel[dst] == address
            assert address in t.fde
            ref.update(symbol=sym.name, resolved=hex(address))
            continue
        assert op.bytes[0] == 232 and dst in t.fde
        if sym.name:
            child, fn = funcs[sym.name]
        else:
            child = obj
            fn, = [f for f in child.funcs if f[3] == sym["st_shndx"] and f[4] == 0]
        name, raw, fields2, _, _ = fn
        assert bindings.setdefault(name, dst) == dst
        size = t.fde[dst]-dst
        match = len(raw) == size and equal(raw, t.read(dst, size), masks(fields2, raw))
        ref.update(symbol=name, compiled_size=len(raw), native_size=size, qualified=match,
                   child_sha256=sha(raw))
        if match:
            ref["child_masks"] = masks(fields2, raw)
        if "serialize_field" in name:
            assert match
            key_refs = []
            for y, kind, s, _ in fields2:
                if kind == 2:
                    addr = visitors.rel(t, dst+y)
                    if 0x60cb4b <= addr < 0x60cced or addr == 0x459690:
                        value = data(t, child, s, defs, addr)["literal"]
                        keys.append((addr, value))
                        key_refs.append(dict(key=value, field=hex(dst+y), address=hex(addr)))
            ref["key"], = key_refs
        if dst == 0x2753f90:
            assert "EpochTracker" in name
    names = [v for _, v in keys]
    if record == "CStaking":
        assert len(names) == len(set(names)) == 26
        assert ops[0x2c7a02d].bytes[-2:] == b": "
        assert visitors.rel(t, 0x2c7a042) == 0x2753f90
        cursor = 0x60cb4b
        for dst, value in keys:
            assert cursor == dst
            cursor += len(value)
        assert cursor == 0x60cced
    elif record == "Proposal":
        assert names == "title description end votes proposer quorum category".split()
    else:
        assert names == "register_time last_signer_change_time delegations_blocked".split()
    assert len(bindings) == len(set(bindings.values()))
    row = dict(start=start, end=end, symbol=symbol, source_offset=offset,
               record=record, path=edges, keys=names,
               target_body_sha256=sha(native), source_body_sha256=sha(body),
               raw_equal=sum(u == v for u, v in zip(body, native)),
               unwind=unwind(t, start, obj, section),
               relocations=relocations, references=refs)
    return body, row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("enable assertions")
    t = state.Target()
    print("node115", sha(t.raw))
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
          "capstone", tracker.capstone.__version__)
    first, second, skip = map(load, args.builds)
    rows, data = [], bytearray()
    for record in CASES:
        body, row = compare(t, first, record, len(data))
        assert (body, row) == compare(t, second, record, len(data))
        bad = function(skip[0], record)[1][1]
        assert (bad == body) == (record != "CStaking")
        row.update(skip_size=len(bad), skip_sha256=sha(bad))
        calls = {r["destination"]: r["qualified"] for r in row["references"] if "qualified" in r}
        n = len(row["relocations"])
        print(f"{row['start']:#x}..{row['end']:#x} raw={row['raw_equal']}/{len(body)} "
              f"outside_equal={len(body)-4*n} fields={n} keys={len(row['keys'])} skip={len(bad)}")
        print("direct children", sum(calls.values()), "/", len(calls), "qualified",
              "gaps", sorted(k for k in calls if not calls[k]))
        rows.append(row)
        data.extend(body)
    doc = json.dumps(dict(target_sha256=state.SHA, records=rows), indent=2, sort_keys=True) + "\n"
    for name, content in [("bodies.bin", data), ("census.json", doc.encode())]:
        if args.write:
            (HERE/name).write_bytes(content)
        assert (HERE/name).read_bytes() == content
        print(name, sha(content))
    print("PASS two builds, CIE, CFI, keys, skip control, shift, truncation, flip, each omitted mask")


if __name__ == "__main__":
    main()
