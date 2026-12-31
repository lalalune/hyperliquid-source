"""RE-008 #3928. Compare post-ThinLTO byte-sequence visitors with node 115."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREFIX = HERE.relative_to(ROOT).as_posix()
WINDOW_PREFIX = "node115-staking-byte-sequence-"
SPEC = importlib.util.spec_from_file_location("state", HERE.parent / "RE-008-alt-state-decoders/census.py")
state = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(state)

# target, caller, call instruction, name, positional arity
CASES = [
    (0x1807ff0, 0x1a66950, 0x1a67a71, "ValidatorState", 3),
    (0x18344d0, 0x1ad6690, 0x1ad7682, "Proposal", 7),
    (0x1840660, 0x1b0a010, 0x1b0ac94, "L1VoteStakes", 2),
    (0x1841ea0, 0x1c23560, 0x1c245f5, "ActionTracker", 4),
    (0x184f210, 0x1977170, 0x1977f34, "CValidatorStakes", 3),
    (0x1863120, 0x1a6c5e0, 0x1a6d66b, "CValidatorProfile", 6),
    (0x2f8c880, 0x3245da0, 0x3246ec1, "ValidatorState", 3),
    (0x2fea4a0, 0x31995c0, 0x319a64b, "CValidatorProfile", 6),
    (0x2fead60, 0x334ed60, 0x334fa8d, "PendingWithdrawals", 2),
    (0x2fc03c0, 0x32f4c10, 0x32f5735, "EpochTracker", 5),
]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    src, ev = PREFIX + "/bodies.bin", PREFIX + "/census.json"
    windows = []
    for n, r in enumerate(records):
        a = r["start"]
        # Main registered the baseline visitors, cleanup and both map twins.
        # Keep their comparisons as controls and preserve original record indices.
        if a != 0x183a8b0:
            continue
        label = f"staking {r['name']}::visit_seq over copied bytes ({a:#x})"
        windows.append(dict(
            id=WINDOW_PREFIX + f"{a:x}", target="node115", component="staking",
            label=label,
            start=a, end=r["end"], target_body_sha256=r["target_sha"],
            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                        length=r["end"] - a, body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild", evidence=ev,
            boundary_basis="Complete node 115 FDE, direct call and equal-length post-ThinLTO STT_FUNC",
            relocations=dict(path=ev, pointer=["records", n, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def rel(t, field):
    return field + 4 + struct.unpack("<i", t.read(field, 4))[0]


def unwind(t, a, obj, section):
    # Both encodings here use sdata4 pcrel initial_location and LSDA.
    hdr = t.sec[".eh_frame_hdr"][0]
    row = hdr + 12 + 8 * t.starts.index(a)
    start, fde = struct.unpack("<ii", t.read(row, 8))
    fde += hdr
    assert start + hdr == a and rel(t, fde + 8) - 4 == a
    size = struct.unpack("<I", t.read(fde, 4))[0] + 4
    native = t.read(fde, size)
    assert native[16] in (0, 4) and struct.unpack_from("<I", native, 12)[0] == t.fde[a] - a

    eh, = [j for j, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    x, = [x for x, (k, sym, add) in obj.relocs[eh].items()
          if k == 2 and sym["st_shndx"] == section and add == 0]
    data = obj.bytes(eh)
    length = struct.unpack_from("<I", data, x - 8)[0] + 4
    built = data[x - 8:x - 8 + length]
    if native[16] == 0:
        assert built[12:] == native[12:]
        return dict(fde=hex(fde), cfi=built[17:].hex(), lsda=None, table="")
    lsda = rel(t, fde + 17) - 4
    assert built[12:17] == native[12:17] and built[21:] == native[21:]
    k, sym, add = obj.relocs[eh][x + 9]
    j = sym["st_shndx"]
    assert k == 2 and sym["st_value"] + add == 0 and not obj.relocs.get(j)
    table = obj.bytes(j)
    assert table and table == t.read(lsda, len(table))
    return dict(fde=hex(fde), cfi=built[21:].hex(), lsda=hex(lsda), table=table.hex())


def collect(t, folder, epoch=False):
    wanted = {t.fde[a] - a: name for a, _, _, name, _ in CASES}
    found = {}
    for path in sorted(folder.glob("alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o")):
        if b"visit_seq" not in path.read_bytes():
            continue
        obj = state.Obj(path)
        for fn in obj.funcs:
            sym, b, _, _, pos = fn
            name = wanted.get(len(b))
            if (name == "EpochTracker") != epoch:
                continue
            if epoch and "H160" in sym:
                name = "H160"
            if not name or name not in sym or "visit_seq" not in sym or "SeqDeserializer" not in sym:
                continue
            if name == "EpochTracker" and "CSigner" not in sym:
                continue
            assert name not in found and pos == 0 and "Copied" in sym and "rmp_serde" in sym
            found[name] = (obj, fn)
    return found


def matches(code, target, fields):
    if len(code) != len(target):
        return False
    mask = {p for r in fields for p in range(r["offset"], r["offset"] + 4)}
    return all(x == y or p in mask for p, (x, y) in enumerate(zip(code, target)))


def compare(t, case, obj, fn, helpers):
    a, caller, call, name, count = case
    end = t.fde[a]
    sym, b, fields, sec, _ = fn
    target = t.read(a, end - a)
    assert caller <= call < t.fde[caller] - 4 and t.read(call, 1) == b"\xe8" and rel(t, call + 1) == a
    assert len(b) == end - a and (end in t.fde or t.read(end, 1) == b"\xcc")
    expect = f"struct {name} with {count} elements".encode()
    masks, refs, kinds = [], [], set()
    for x, k, s, add in fields:
        assert k in (2, 4, 9) and add == -4 and b[x:x+4] == bytes(4)
        dest = rel(t, a + x)
        label = s.name or obj.sections[s["st_shndx"]].name
        masks.append(dict(offset=x, kind=k, addend=add, width=4))
        if k == 4:
            if label == "_Unwind_Resume":
                assert dest == 0x63f0a50 and t.read(dest, 2) == b"\xff\x25" and rel(t, dest+2) == 0x64ee178
                category = "plt"
            else:
                assert dest in t.fde and dest in helpers
                category = "callee"
        elif k == 9:
            assert t.rel[dest] in t.fde
            category = "got"
        elif dest in (0x641ce90, 0x64624d0):
            assert t.read(dest, 24) == struct.pack("<QQQ", 0, 16, 8) and t.rel[dest+24] == 0x5c4f180
            category = "vtable"
        elif dest in (0x642e2b8, 0x6473f88):
            assert t.read(t.rel[dest], 64).endswith(b"serde_core/src/de/value.rs")
            assert t.read(dest+8, 16) == struct.pack("<QII", 64, 1096, 17)
            category = "location"
        else:
            assert t.read(dest+8, 8) == struct.pack("<Q", len(expect))
            assert t.read(t.rel[dest], len(expect)) == expect
            j = s["st_shndx"]
            _, string, off = obj.relocs[j][s["st_value"]]
            off += string["st_value"]
            assert obj.bytes(string["st_shndx"])[off:off+len(expect)] == expect
            category = "diagnostic"
        kinds.add(category)
        refs.append([x, category, hex(dest), hex(t.rel[dest]) if dest in t.rel else None, label])
    assert {"location", "vtable", "diagnostic", "callee"} <= kinds
    assert matches(b, target, masks)
    assert not matches(b[:-1], target, masks) and not matches(b, t.read(a+1, len(b)), masks)
    assert not matches(bytes([b[0] ^ 1]) + b[1:], target, masks)
    for r in masks:
        assert not matches(b, target, [m for m in masks if m != r])
    raw = sum(x == y for x, y in zip(target, b))
    eh = unwind(t, a, obj, sec)
    print(f"{a:#x}..{end:#x} {name} caller={call:#x} raw={raw}/{len(b)} fields={len(fields)} "
          f"outside_diff=0 CFI={len(eh['cfi'])//2} LSDA={len(eh['table'])//2}")
    return dict(start=a, end=end, name=name, caller=hex(caller), call=hex(call), symbol=sym,
                source_body_sha256=sha(b), target_sha=sha(target), raw_equal=raw, unwind=eh,
                relocations=masks, references=refs)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("objects", type=Path)
    parser.add_argument("global_objects", type=Path)
    parser.add_argument("stakes_objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("assertions required")
    t = state.Target()
    print("node115", sha(t.raw))
    registry = state.byte_progress.load_registry(ROOT, "research/byte-windows.json")["windows"]
    helpers = {w["start"] for w in registry
               if w["target"] == "node115" and w["start"] in t.fde and t.fde[w["start"]] == w["end"]}
    funcs = collect(t, args.objects)
    funcs.update(collect(t, args.global_objects, epoch=True))
    bindings = {}
    records, bodies, offsets = [], bytearray(), {}
    for case in CASES:
        obj, fn = funcs[case[3]]
        row = compare(t, case, obj, fn, helpers)
        if case[3] == "EpochTracker":
            alt_obj, alt_fn = funcs["H160"]
            alternative = compare(t, case, alt_obj, alt_fn, helpers)
            assert alt_fn[1] == fn[1] and alternative["relocations"] == row["relocations"]
            row["alternative_symbol"] = alternative["symbol"]
            print("CSigner and H160 equal, counted once")
        for _, kind, dest, _, label in row["references"]:
            if kind in ("callee", "got", "plt"):
                # Separate replicated decoder clusters may use different helper instances.
                key = (kind == "callee" and case[0] >= 0x2f00000, label)
                assert bindings.setdefault(key, dest) == dest
        if fn[0] not in offsets:
            offsets[fn[0]] = len(bodies)
            bodies.extend(fn[1])
        row["source_offset"] = offsets[fn[0]]
        records.append(row)
    from cleanup import cleanup
    drop, code = cleanup(t)
    drop["source_offset"] = len(bodies)
    bodies.extend(code)
    records.append(drop)
    # The dtor at 0x18a60e0 is compared above. Its counterpart in the
    # upper decoder is a callee reference only, outside this lane.
    twins = [(0x183a3b0, 0x1b95190, 0x1b95cf6), (0x2fc07d0, 0x322ae60, 0x322b9c6)]
    candidates, sets = [], {}
    for path in args.stakes_objects.glob("alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o"):
        if b"EpochTracker" not in path.read_bytes():
            continue
        obj = state.Obj(path)
        for fn in obj.funcs:
            if len(fn[1]) == 1442 and all(word in fn[0] for word in (
                    "EpochTracker", "BTreeSet", "visit_seq", "SeqDeserializer", "Copied", "rmp_serde")):
                key, = [k for k in ("User", "CSigner") if k in fn[0]]
                assert key not in sets
                sets[key] = obj, fn
            if len(fn[1]) == 1280 and all(word in fn[0] for word in (
                    "EpochTracker", "CValidatorStakes", "visit_seq", "SeqDeserializer", "Copied", "rmp_serde")):
                candidates.append((obj, fn))
    (obj, fn), = candidates
    for a, caller, call in twins:
        cleanup_va = 0x18a60e0 if a == twins[0][0] else 0x302e530
        assert t.fde[cleanup_va] - cleanup_va == (216 if a == twins[0][0] else 314)
        row = compare(t, (a, caller, call, "EpochTracker", 5), obj, fn, helpers | {cleanup_va})
        edges = [(x, label) for x, _, dst, _, label in row["references"] if dst == hex(cleanup_va)]
        assert [x for x, _ in edges] == [985, 1247]
        assert all("drop_in_place" in label and "CValidatorStakes" in label for _, label in edges)
        row.update(source_offset=len(bodies), name="EpochTracker<CValidatorStakes>")
        records.append(row)
    bodies.extend(fn[1])
    case = (0x183a8b0, 0x1c37fa0, 0x1c38ac5, "EpochTracker", 5)
    obj, fn = sets["CSigner"]
    row = compare(t, case, obj, fn, helpers)
    other, alt = sets["User"]
    alternative = compare(t, case, other, alt, helpers)
    assert fn[1] == alt[1] and row["relocations"] == alternative["relocations"]
    assert row["unwind"] == alternative["unwind"]
    assert row["end"] == 0x183ae52
    # The newtype of the key is not distinguished by this path.
    row.update(source_offset=len(bodies), name="EpochTracker<BTreeSet<_>>",
               alternative_symbol=alternative["symbol"], alternative_references=alternative["references"])
    records.append(row)
    bodies.extend(fn[1])
    print("CSigner and User set visitors agree, counted once")
    data = json.dumps(dict(target_sha256=state.SHA, records=records), indent=2, sort_keys=True) + "\n"
    for path, content in [(HERE/"census.json", data.encode()), (HERE/"bodies.bin", bodies)]:
        if args.write:
            path.write_bytes(content)
        assert path.read_bytes() == content
        print(path.name, sha(content))
    if not args.write:
        expected = build_delta(records, sha(bodies), sha(data.encode()))
        assert len(expected["windows"]) == 1
        for row in records[:-1]:
            owner, = [w for w in registry if w["target"] == "node115" and w["start"] == row["start"]]
            assert not owner["id"].startswith(WINDOW_PREFIX)
            assert owner["end"] == row["end"] and owner["target_body_sha256"] == row["target_sha"]
        shard = json.loads((ROOT/"research/byte-windows/fp-staking.json").read_bytes())
        assert [w for w in shard["windows"] if w["id"].startswith(WINDOW_PREFIX)] == expected["windows"]
        pins = json.loads((ROOT/"research/byte-windows.json").read_bytes())["evidence_sha256"]
        assert expected["evidence_sha256"].items() <= pins.items()
    print("PASS shifted start, shortened extent, opcode flip and each missing mask rejected")


if __name__ == "__main__":
    main()
