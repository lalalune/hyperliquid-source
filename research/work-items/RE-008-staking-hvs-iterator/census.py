"""RE-008 #3928, static comparison of the hvs BTreeMap iterator and direct helpers."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").exists())
ITEMS = ROOT / "research/work-items"
spec = importlib.util.spec_from_file_location("visitors", ITEMS / "RE-008-staking-byte-sequences/census.py")
visitors = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visitors)
sha, state = visitors.sha, visitors.state
WINDOW_PREFIX = "node115-staking-hvs-iterator-"
STEP, EDGE, KV = 0x238a560, 0x1d67e00, 0x1c62800
UNWRAP, PANIC = 0x64df830, 0x64e1f18
DIAG = b"attempted to instantiate uninhabited type `l1::hard_quorum_policy::NoVoter`"
SITES = {
    STEP: [(81, 2, 0x642e318), (87, 9, UNWRAP), (287, 4, EDGE),
           (295, 4, KV), (302, 2, 0x642fbc0), (308, 9, UNWRAP)],
    EDGE: [],
    KV: [(4, 2, 0x5cd6d0), (15, 9, PANIC)],
}


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    row = records[0]
    assert row["start"] == STEP and row["end"] == STEP + 316
    window = dict(id=WINDOW_PREFIX + "238a560", target="node115", component="foundation",
                  dependency="rust-alloc", label="alloc BTreeMap Iter::next for CStaking.jvt hvs (NoVoter, 12-byte layout)",
                  start=STEP, end=STEP+316, target_body_sha256=row["target_body_sha256"],
                  source=dict(path=code, encoding="binary", offset=0, length=316,
                              body_sha256=row["source_body_sha256"]),
                  source_kind="published-crate rebuild", evidence=ev,
                  boundary_basis="Complete #115 FDE, two hvs caller edges, rustc 1.95.0 STT_FUNC, CFI and LSDA",
                  relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, ev: census_sha})


def compile_probe(parent, units=2, width=3):
    with tempfile.TemporaryDirectory(dir=parent) as d:
        out = Path(d)
        (out / "step.rs").write_text((HERE / "step.rs").read_text(encoding="utf-8").replace("[u32; 3]", f"[u32; {width}]"), encoding="utf-8")
        (out / "l1.rs").write_bytes((HERE / "l1.rs").read_bytes())
        def rustc(*args):
            subprocess.run(["rustc", "+1.95.0", "-O", *args], cwd=d, check=True)
        rustc("--crate-type", "rlib", "l1.rs")
        rustc("--edition=2021", "--crate-type", "lib", "--extern", "l1=libl1.rlib",
              f"-Ccodegen-units={units}", "--emit=obj", "step.rs")
        objects = [state.Obj(p) for p in sorted(out.glob("*.o"))]
        assert len(objects) == units
        return {fn[0]: (obj, fn) for obj in objects for fn in obj.funcs}


def function(funcs, part):
    item, = [pair for name, pair in funcs.items() if part in name]
    return item


def record(t, a):
    return t.read(a, 4 + int.from_bytes(t.read(a, 4), "little"))


def unwind(t, a, obj, section):
    eh, = [i for i, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    raw = obj.bytes(eh)
    loc, = [p for p, (k, s, add) in obj.relocs[eh].items()
            if k == 2 and s["st_shndx"] == section and add == 0]
    cie = loc - 4 - struct.unpack_from("<I", raw, loc-4)[0]
    assert cie == 0
    source = raw[:4 + struct.unpack_from("<I", raw)[0]]
    if a == EDGE:
        # The last source FDE has four more alignment nops.
        fde = 0xce61b8
        assert visitors.rel(t, fde+8)-4 == EDGE
        native = record(t, fde)
        built = raw[loc-8:loc-4+struct.unpack_from("<I", raw, loc-8)[0]]
        assert built[12:17] == native[12:17] == struct.pack("<IB", 202, 0)
        assert built[17:] == bytes(7) and native[17:] == bytes(3)
        row = dict(fde=hex(fde), cfi=native[17:].hex(), source_cfi=built[17:].hex(), lsda=None)
    else:
        row = visitors.unwind(t, a, obj, section)
        fde = int(row["fde"], 16)
    ca = fde+4-int.from_bytes(t.read(fde+4, 4), "little")
    native = record(t, ca)
    if a == STEP:
        k, s, add = obj.relocs[eh][19]
        assert (k, s.name, add) == (2, "DW.ref.rust_eh_personality", 0)
        k, sym, add = obj.relocs[s["st_shndx"]][0]
        assert (k, sym.name, add) == (1, "rust_eh_personality", 0)
        slot = visitors.rel(t, ca+19)-4
        assert (slot, t.rel[slot]) == (0x64efa28, 0x5cad7b0)
        assert source[:19] + struct.pack("<i", slot-ca-19) + source[23:] == native
        assert row["lsda"] == "0x214d3c" and len(bytes.fromhex(row["table"])) == 16
        row.update(personality_slot=hex(slot), personality_target=hex(t.rel[slot]))
    else:
        assert native == source and row["lsda"] is None
    return dict(**row, cie=hex(ca), cie_bytes=native.hex())


def bind(t, a, obj, funcs, k, sym, dest):
    if k == 4:
        assert sym.name == funcs[dest][1][0]
        return dict(callee=sym.name)
    if k == 9:
        suffix, code = {UNWRAP: ("unwrap_failed", 0x1680c10), PANIC: ("panic_nounwind", 0x1680c90)}[dest]
        assert sym.name.endswith(suffix) and t.rel[dest] == code
        return dict(symbol=sym.name, target=hex(code), body_sha256=sha(t.read(code, t.fde[code]-code)))
    section, pos, size = obj.referent(sym, 0)
    data = obj.bytes(section)[pos:]
    if a == KV:
        assert size == 75 and data == DIAG == t.read(dest, size)
        return dict(diagnostic=data.decode())
    assert len(data) == 24 and data[8:] == t.read(dest+8, 16)
    kind, path, add = obj.relocs[section][pos]
    i, off, _ = obj.referent(path, add)
    n, line, col = struct.unpack("<QII", data[8:])
    text = obj.bytes(i)[off:off+n]
    assert kind == 1 and t.rel[dest] == 0x43a956
    assert text == t.read(t.rel[dest], n) and text.endswith(b"/btree/navigate.rs")
    return dict(path=text.decode(), va=hex(t.rel[dest]), line=line, column=col)


def place(raw, a, fields):
    result = bytearray(raw)
    for x, _, dest in fields:
        struct.pack_into("<i", result, x, dest-4-(a+x))
    return bytes(result)


def compare(t, built):
    funcs = {STEP: function(built, "hvs_next"), KV: function(built, "into_kv"),
             EDGE: function(built, "next_leaf_edge")}
    rows = []
    for a, n in [(STEP, 316), (EDGE, 202), (KV, 19)]:
        obj, (name, raw, fields, section, pos) = funcs[a]
        assert pos == 0 and obj.bytes(section) == raw and len(raw) == n == t.fde[a]-a
        target = t.read(a, n)
        refs, masks = [], []
        for (x, k, sym, add), (off, kind, dest) in zip(fields, SITES[a], strict=True):
            assert (x, k, add, raw[x:x+4]) == (off, kind, -4, bytes(4))
            assert visitors.rel(t, a+x) == dest
            refs.append(dict(offset=x, destination=hex(dest), **bind(t, a, obj, funcs, k, sym, dest)))
            masks.append(dict(offset=x, kind=k, addend=add, width=4))
        linked = place(raw, a, SITES[a])
        assert linked == target and linked[:-1] != target and linked != t.read(a-1, n) and linked != t.read(a+1, n)
        for j, (x, k, dest) in enumerate(SITES[a]):
            others = SITES[a][:j] + SITES[a][j+1:]
            assert place(raw, a, others) != target
            assert place(raw, a, others + [(x, k, dest+1)]) != target
        masked = {j for x, _, _ in SITES[a] for j in range(x, x+4)}
        for j in set(range(n)) - masked:
            bad = raw[:j] + bytes([raw[j]^1]) + raw[j+1:]
            assert place(bad, a, SITES[a]) != target
        rows.append(dict(start=a, end=a+n, symbol=name, source_hex=raw.hex(), placed_hex=linked.hex(),
                         raw_equal=sum(x == y for x, y in zip(raw, target)), placed_equal=n,
                         target_body_sha256=sha(target), source_body_sha256=sha(raw), relocations=masks,
                         references=refs, unwind=unwind(t, a, obj, section)))
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("assertions required")
    t = state.Target()
    print("node115", state.SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    parent = ROOT / "work"
    parent.mkdir(exist_ok=True)
    rows = compare(t, compile_probe(parent))
    assert rows == compare(t, compile_probe(parent))
    # Trace both calls from the complete, separately measured hvs collector.
    previous = json.loads((ITEMS / "RE-008-staking-retired-votes/census.json").read_bytes())
    hvs, = [r for r in previous["records"] if r["start"] == 0x25408c0]
    assert previous["target_sha256"] == state.SHA and t.fde[hvs["start"]] == hvs["end"]
    assert hvs["target_body_sha256"] == sha(t.read(hvs["start"], 800))
    calls = [int(r["site"], 16) for r in hvs["references"] if r["destination"] == hex(STEP)]
    assert calls == [0x2540a2f, 0x2540a5e]
    for addr in calls:
        assert t.read(addr, 1) == b"\xe8" and visitors.rel(t, addr+1) == STEP
        print("hvs", hex(addr), t.read(addr, 5).hex(), "->", hex(STEP))
    for r in rows:
        print(hex(r["start"]), r["end"]-r["start"], "raw", r["raw_equal"], "placed", r["placed_equal"],
              "fields", len(r["relocations"]), "FDE", r["unwind"]["fde"], "LSDA", r["unwind"]["lsda"])
    assert [r["raw_equal"] for r in rows] == [292, 202, 11]
    source = bytes.fromhex(rows[0]["source_hex"])
    rows[0]["source_offset"] = 0
    for a in (0x37cd3f0, 0x513d120):
        assert t.fde[a] == a+316 and visitors.matches(source, t.read(a, 316), rows[0]["relocations"])
        assert visitors.rel(t, a+295) != KV and t.read(a, 316) != bytes.fromhex(rows[0]["placed_hex"])
        print("excluded twin", hex(a), "into_kv", hex(visitors.rel(t, a+295)))
    for units, width, size in [(1, 3, 270), (2, 2, 276), (2, 4, 320)]:
        _, fn = function(compile_probe(parent, units, width), "hvs_next")
        assert len(fn[1]) == size != len(source)
        print("control units", units, "value bytes", width*4, "body", size, sha(fn[1]))
    doc = json.dumps(dict(target_sha256=state.SHA, records=rows), indent=2) + "\n"
    for path, data in [(HERE/"bodies.bin", source), (HERE/"census.json", doc.encode())]:
        if args.write:
            path.write_bytes(data)
        assert path.read_bytes() == data
        print(path.name, sha(data))
    print("PASS independent builds, shifts, truncation, omitted and retargeted relocations, unmasked bit flips")


if __name__ == "__main__":
    main()
