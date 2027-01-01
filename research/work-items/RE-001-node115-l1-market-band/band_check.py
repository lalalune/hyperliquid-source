"""RE-001 #3929. Predict all six band operands from a distinct cache getter."""
import json
from pathlib import Path
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
WORK = ROOT / "work/l1-market-band"
sys.path[:0] = [str(HERE.parent / p) for p in (
    "RE-001-node115-evm-pool-replace", "RE-012-node115-listen-bind-delay")]
from replay_replace import (base, closure, resolve, sha, names, Image,
                            eh_frame_records, load, upsert_windows, report, pool)
from replay_queue import plain_unwind
from placement import place

BAND, GET, CALLER = 0x38bcaa0, 0x1560a40, 0x38bc000
ID = "node115-l1-market-band-38bcaa0"
SHARD = "research/byte-windows/fp-l1-shared.json"


def objects(label):
    d = WORK / label
    funcs, data, hashes = {}, {}, {}
    for path in sorted(d.glob("band.*.o")):
        if not path.name.startswith(("band.band.", "band.cache.")):
            continue
        obj = base.Obj(path)
        hashes[path.name] = sha(path.read_bytes())
        for f in obj.funcs:
            if f[0] in funcs:
                raise ValueError(f'duplicate function {f[0]} in {path.name}')
            funcs[f[0]] = obj, f
        for s in obj.st.iter_symbols():
            if s.name and isinstance(s["st_shndx"], int):
                if s.name in data:
                    raise ValueError(f'duplicate data symbol {s.name} in {path.name}')
                data[s.name] = obj, s
    return hashes, funcs, data


def compare(t, a, fn):
    raw = t.read(a, t.fde[a] - a)
    assert len(fn[1]) == len(raw) and fn[4] == 0
    rel = base.rows_for(fn)
    c = base.byte_progress.compare(fn[1], raw, rel)
    assert c["relocation_qualified"]
    return dict(start=a, end=t.fde[a], symbol=fn[0], source=fn[1].hex(),
                target=raw.hex(), fields=rel, comparison=c)


def predict(t, funcs, data, band):
    # Establish the symbol -> VA map exclusively from the out-of-line getter.
    getter, = [f for _, f in funcs.values() if "16cached_arguments17" in f[0]]
    peer = compare(t, GET, getter)
    assert peer["comparison"]["raw_equal_bytes"] == 67
    sym = {}
    for off, kind, s, add in getter[2]:
        assert kind in (2, 9) and s.name
        addr = resolve(t, GET+off) - 4 - add
        assert sym.setdefault(s.name, addr) == addr
    cell, table, loc, got = [s.name for x, k, s, d in getter[2] if x in (32, 61, 68, 84)]
    assert len(sym) == 4 and "9ARGUMENTS" in cell and got.endswith("Once4call")
    assert t.rel[sym[got]] == 0x5c87d50 and 0x5c87d50 in t.fde
    assert [s.name for x, k, s, d in band[2]] == [cell, cell, cell, table, loc, got]
    assert [(x,k,d) for x,k,s,d in band[2]] == [
        (84,2,20),(101,2,-4),(120,2,20),(127,2,-4),(134,2,-4),(152,9,-4)]
    targets = [(sym[s.name]+d+4, s.name) for x,k,s,d in band[2]]
    assert all(band[1][x:x+4] == bytes(4) for x,k,s,d in band[2])
    linked = place(band[1], BAND, base.rows_for(band), targets)

    values, helpers = {}, {}
    def check_data(name, dest, size, fields):
        obj, s = data[name]
        i = s["st_shndx"]
        assert s["st_size"] == size
        b = obj.bytes(i)[:size]
        assert s["st_value"] == 0 and len(b) == size and b == t.read(dest, size)
        entries = obj.relocs[i]
        assert sorted(entries) == list(fields)
        assert {x:t.rel[dest+x] for x in range(0,size,8) if dest+x in t.rel} == fields
        refs = []
        for x in fields:
            k, r, add = entries[x]
            assert (k, add) == (1, 0)
            key = r.name or obj.sections[r["st_shndx"]].name.removeprefix(".text.")
            refs.append([x, key, fields[x]])
        values[hex(dest)] = dict(symbol=name, bytes=b.hex(), refs=refs)
        return refs

    init, = check_data(cell, sym[cell], 32, {0:0x1568de0})
    callbacks = check_data(table, sym[table], 40, {24:0x1568980, 32:0x155fd80})
    path, = check_data(loc, sym[loc], 24, {0:0x44e31f})
    check_data(path[1], path[2], 77, {})
    assert t.read(path[2],77).endswith(b"/std/src/sync/once.rs\0")
    assert "vtable.shim" in callbacks[0][1] and "call_once_force" in callbacks[1][1]
    for _, symbol, a in callbacks:
        obj, f = funcs[symbol]
        row = compare(t, a, f)
        assert [resolve(t,a+x) for x,k,s,d in f[2]] == [0x63fe330,0x64df830,0x64dffd0]
        assert [t.rel[x] for x in (0x63fe330,0x64df830,0x64dffd0)] == [path[2],0x1680c10,0x5c9d1a0]
        assert names(obj,f)[1].endswith("unwrap_failed") and names(obj,f)[2].endswith("panic_poisoned")
        assert obj.bytes(f[2][0][2]["st_shndx"]) == t.read(0x63fe330,24)
        helpers[hex(a)] = row
    initializer = report(t, init[2], funcs[init[1]])
    assert initializer["result"] == "extent mismatch"
    return linked, dict(symbols=sym, targets=targets, getter=peer, data=values,
                        callbacks=helpers, initializer=initializer, once=t.rel[sym[got]])


def main():
    t = base.Target()
    hashes, funcs, data = objects("first")
    assert hashes == objects("second")[0]
    obj, f = funcs["market_cap_in_band"]
    linked, evidence = predict(t, funcs, data, f)
    raw = t.read(BAND, t.fde[BAND]-BAND)
    assert linked == raw and len(linked) == 212
    assert [a for a in t.bylen[212] if t.read(a,212) == linked] == [BAND]
    row = compare(t, BAND, f)
    assert row["comparison"]["raw_equal_bytes"] == 188
    assert all(resolve(t,BAND+r["offset"]) == d for r,(d,_) in
               zip(row["fields"], evidence["targets"], strict=True))
    frame, = [r for r in eh_frame_records(t.raw)[1] if r["start"] == BAND]
    row["unwind"] = plain_unwind(obj, f, Image(t.raw), frame)
    control = report(t, BAND, objects("default")[1]["market_cap_in_band"])
    assert control["length"] == 188 and control["result"] == "extent mismatch"
    swapped = objects("swapped")[1]["market_cap_in_band"][1]
    negative = base.byte_progress.compare(swapped[1],raw,base.rows_for(swapped))
    assert negative["non_relocation_difference_offsets"] == [70,72]
    negative.update(source=swapped[1].hex(),fields=base.rows_for(swapped))
    assert linked != raw[:-1] and linked != t.read(BAND+1,212)
    rejected = 0
    for i in range(212):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert bad != linked
        if base.byte_progress.compare(f[1], bad, row["fields"])["relocation_qualified"]:
            rejected += 1
    assert rejected == 24
    closure.WORK.mkdir(exist_ok=True)
    g = closure.Graph(t.raw, "--cache" in sys.argv)
    assert g.referrers(BAND) == {CALLER} and g.end[CALLER] == 0x38bca91
    assert [pc for x,op,pc in g.sites[CALLER] if x == BAND] == [0x38bc886]
    assert t.read(0x38bc886,1) == b"\xe8" and resolve(t,0x38bc887) == BAND
    assert t.read(0x38bc88b,4) == b"\x84\xc0\x0f\x85" and resolve(t,0x38bc88f) == 0x38bc7c6
    row.update(caller=[CALLER,g.end[CALLER],0x38bc87e,t.read(0x38bc87e,21).hex()],
               sites=g.sites[BAND], masked_mutations_rejected_by_placement=rejected)
    output = dict(target_sha256=base.SHA, objects=hashes, cache_source=sha((WORK/"cache.rs").read_bytes()),
                  band=row, prediction=evidence, default_build=control, swapped=negative, placed_sha256=sha(linked))
    record = HERE/"records.json"
    source = HERE/"placed.bin"
    payload = (json.dumps(output, sort_keys=True, indent=1)+"\n").encode()
    if "--write" in sys.argv:
        record.write_bytes(payload)
        source.write_bytes(linked)
    assert record.read_bytes() == payload and source.read_bytes() == linked
    print(base.SHA, hex(BAND), "188/212 before, 212/212 after getter placement, default 188 B")
    if "--write" in sys.argv and "--register" not in sys.argv:
        return
    pins = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in (record,source)}
    window = dict(id=ID, label="Hyperliquidity market cap band with argument cache",
                  target="node115",component="l1-shared",start=BAND,end=t.fde[BAND],
                  target_body_sha256=sha(raw),source_kind="Rust 1.95.0 ThinLTO probe with peer-based placement",
                  boundary_basis="Complete FDE, STT_FUNC and CFI, 6 fields predicted from 0x1560a40",
                  evidence=str(record.relative_to(ROOT)), relocations=None,
                  source=dict(path=str(source.relative_to(ROOT)),encoding="binary",offset=0,
                              length=len(linked),body_sha256=sha(linked)))
    registry = load()
    hits = [w for w in registry["windows"] if w["target"]=="node115"
            and w["start"] < t.fde[BAND] and BAND < w["end"]]
    assert hits == [window] or (not hits and "--register" in sys.argv),hits
    if "--register" in sys.argv:
        upsert_windows([window],shard=SHARD,evidence=pins)
    else:
        assert pins.items() <= registry["evidence_sha256"].items()
        assert window in json.loads(Path(SHARD).read_bytes())["windows"]


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    main()
