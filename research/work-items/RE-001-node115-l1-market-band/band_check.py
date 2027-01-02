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
            funcs[f[0]] = obj, f
        for s in obj.st.iter_symbols():
            if s.name and isinstance(s["st_shndx"], int):
                data[s.name] = obj, s
    return hashes, funcs, data


def compare(t, a, fn):
    raw = t.read(a, t.fde[a] - a)
    if not (len(fn[1]) == len(raw) and fn[4] == 0):
        raise AssertionError()
    rel = base.rows_for(fn)
    c = base.byte_progress.compare(fn[1], raw, rel)
    if not (c["relocation_qualified"]):
        raise AssertionError()
    return dict(start=a, end=t.fde[a], symbol=fn[0], source=fn[1].hex(),
                target=raw.hex(), fields=rel, comparison=c)


def predict(t, funcs, data, band):
    # Establish the symbol -> VA map exclusively from the out-of-line getter.
    getter, = [f for _, f in funcs.values() if "16cached_arguments17" in f[0]]
    peer = compare(t, GET, getter)
    if not (peer["comparison"]["raw_equal_bytes"] == 67):
        raise AssertionError()
    sym = {}
    for off, kind, s, add in getter[2]:
        if not (kind in (2, 9) and s.name):
            raise AssertionError()
        addr = resolve(t, GET+off) - 4 - add
        if not (sym.setdefault(s.name, addr) == addr):
            raise AssertionError()
    cell, table, loc, got = [s.name for x, k, s, d in getter[2] if x in (32, 61, 68, 84)]
    if not (len(sym) == 4 and "9ARGUMENTS" in cell and got.endswith("Once4call")):
        raise AssertionError()
    if not (t.rel[sym[got]] == 0x5c87d50 and 0x5c87d50 in t.fde):
        raise AssertionError()
    if not ([s.name for x, k, s, d in band[2]] == [cell, cell, cell, table, loc, got]):
        raise AssertionError()
    if not ([(x,k,d) for x,k,s,d in band[2]] == [
        (84,2,20),(101,2,-4),(120,2,20),(127,2,-4),(134,2,-4),(152,9,-4)]):
        raise AssertionError()
    targets = [(sym[s.name]+d+4, s.name) for x,k,s,d in band[2]]
    if not (all(band[1][x:x+4] == bytes(4) for x,k,s,d in band[2])):
        raise AssertionError()
    linked = place(band[1], BAND, base.rows_for(band), targets)

    values, helpers = {}, {}
    def check_data(name, dest, size, fields):
        obj, s = data[name]
        i = s["st_shndx"]
        if not (s["st_size"] == size):
            raise AssertionError()
        b = obj.bytes(i)[:size]
        if not (s["st_value"] == 0 and len(b) == size and b == t.read(dest, size)):
            raise AssertionError()
        entries = obj.relocs[i]
        if not (sorted(entries) == list(fields)):
            raise AssertionError()
        if not ({x:t.rel[dest+x] for x in range(0,size,8) if dest+x in t.rel} == fields):
            raise AssertionError()
        refs = []
        for x in fields:
            k, r, add = entries[x]
            if not ((k, add) == (1, 0)):
                raise AssertionError()
            key = r.name or obj.sections[r["st_shndx"]].name.removeprefix(".text.")
            refs.append([x, key, fields[x]])
        values[hex(dest)] = dict(symbol=name, bytes=b.hex(), refs=refs)
        return refs

    init, = check_data(cell, sym[cell], 32, {0:0x1568de0})
    callbacks = check_data(table, sym[table], 40, {24:0x1568980, 32:0x155fd80})
    path, = check_data(loc, sym[loc], 24, {0:0x44e31f})
    check_data(path[1], path[2], 77, {})
    if not (t.read(path[2],77).endswith(b"/std/src/sync/once.rs\0")):
        raise AssertionError()
    if not ("vtable.shim" in callbacks[0][1] and "call_once_force" in callbacks[1][1]):
        raise AssertionError()
    for _, symbol, a in callbacks:
        obj, f = funcs[symbol]
        row = compare(t, a, f)
        if not ([resolve(t,a+x) for x,k,s,d in f[2]] == [0x63fe330,0x64df830,0x64dffd0]):
            raise AssertionError()
        if not ([t.rel[x] for x in (0x63fe330,0x64df830,0x64dffd0)] == [path[2],0x1680c10,0x5c9d1a0]):
            raise AssertionError()
        if not (names(obj,f)[1].endswith("unwrap_failed") and names(obj,f)[2].endswith("panic_poisoned")):
            raise AssertionError()
        if not (obj.bytes(f[2][0][2]["st_shndx"]) == t.read(0x63fe330,24)):
            raise AssertionError()
        helpers[hex(a)] = row
    initializer = report(t, init[2], funcs[init[1]])
    if not (initializer["result"] == "extent mismatch"):
        raise AssertionError()
    return linked, dict(symbols=sym, targets=targets, getter=peer, data=values,
                        callbacks=helpers, initializer=initializer, once=t.rel[sym[got]])


def main():
    t = base.Target()
    hashes, funcs, data = objects("first")
    if not (hashes == objects("second")[0]):
        raise AssertionError()
    obj, f = funcs["market_cap_in_band"]
    linked, evidence = predict(t, funcs, data, f)
    raw = t.read(BAND, t.fde[BAND]-BAND)
    if not (linked == raw and len(linked) == 212):
        raise AssertionError()
    if not ([a for a in t.bylen[212] if t.read(a,212) == linked] == [BAND]):
        raise AssertionError()
    row = compare(t, BAND, f)
    if not (row["comparison"]["raw_equal_bytes"] == 188):
        raise AssertionError()
    if not (all(resolve(t,BAND+r["offset"]) == d for r,(d,_) in
               zip(row["fields"], evidence["targets"], strict=True))):
        raise AssertionError()
    frame, = [r for r in eh_frame_records(t.raw)[1] if r["start"] == BAND]
    row["unwind"] = plain_unwind(obj, f, Image(t.raw), frame)
    control = report(t, BAND, objects("default")[1]["market_cap_in_band"])
    if not (control["length"] == 188 and control["result"] == "extent mismatch"):
        raise AssertionError()
    swapped = objects("swapped")[1]["market_cap_in_band"][1]
    negative = base.byte_progress.compare(swapped[1],raw,base.rows_for(swapped))
    if not (negative["non_relocation_difference_offsets"] == [70,72]):
        raise AssertionError()
    negative.update(source=swapped[1].hex(),fields=base.rows_for(swapped))
    if not (linked != raw[:-1] and linked != t.read(BAND+1,212)):
        raise AssertionError()
    rejected = 0
    for i in range(212):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (bad != linked):
            raise AssertionError()
        if base.byte_progress.compare(f[1], bad, row["fields"])["relocation_qualified"]:
            rejected += 1
    if not (rejected == 24):
        raise AssertionError()
    closure.WORK.mkdir(exist_ok=True)
    g = closure.Graph(t.raw, "--cache" in sys.argv)
    if not (g.referrers(BAND) == {CALLER} and g.end[CALLER] == 0x38bca91):
        raise AssertionError()
    if not ([pc for x,op,pc in g.sites[CALLER] if x == BAND] == [0x38bc886]):
        raise AssertionError()
    if not (t.read(0x38bc886,1) == b"\xe8" and resolve(t,0x38bc887) == BAND):
        raise AssertionError()
    if not (t.read(0x38bc88b,4) == b"\x84\xc0\x0f\x85" and resolve(t,0x38bc88f) == 0x38bc7c6):
        raise AssertionError()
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
    if not (record.read_bytes() == payload and source.read_bytes() == linked):
        raise AssertionError()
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
    if not (hits == [window] or (not hits and "--register" in sys.argv)):
        raise AssertionError(hits)
    if "--register" in sys.argv:
        upsert_windows([window],shard=SHARD,evidence=pins)
    else:
        if not (pins.items() <= registry["evidence_sha256"].items()):
            raise AssertionError()
        if not (window in json.loads(Path(SHARD).read_bytes())["windows"]):
            raise AssertionError()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    main()
