"""RE-008 #3928. Rebuild the complete staking restore FDE from a unit-valued tree."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
V = runpy.run_path(str(HERE / "verify.py"))
lib, check, BASE, PLAN = (V[k] for k in ("lib", "check", "BASE", "PLAN"))
DROP = 0x392ea10
WINDOW_PREFIX = "node115-staking-restore-3c374e0"


def projection():
    # Keep the previous BTreeSet experiment reproducible.
    return V["source"]().replace(
        "jailed: BTreeSet<Key>", "jailed: std::collections::BTreeMap<Key, ()>"
    ).replace("s\n        .jailed\n        .iter()", "s.jailed.iter().map(|(key, _)| key)")


def place(raw, fields, start=BASE):
    check(len(raw) == 706 and [r["offset"] for r in fields] == V["FIELDS"], "extent or fields")
    out = bytearray(raw)
    for r, dst in zip(fields, PLAN, strict=True):
        p = r["offset"]
        check(raw[p:p+4] == bytes(4), "nonzero RELA input")
        symbol = V["CELL"] if dst == V["CELL"]+24 else dst
        struct.pack_into("<i", out, p, symbol+r["addend"]-start-p)
    return bytes(out)


def verify_body(raw, fields, target, start=BASE):
    placed = place(raw, fields, start)
    check(placed == target and all(V["disp"](target, p, start) == d
                                   for p, d in zip(V["FIELDS"], PLAN, strict=True)), "placement")
    return placed


def compare(node, frames, up, src, alternate):
    fs, tables = lib.build(up, src)
    fn, = fs["restore"]
    raw, target, fields, refs, data, init, path = V["references"](node, frames, fn)
    frame = frames[BASE]
    check(fn[2]["st_size"] == len(raw) == frame["end"]-BASE and
          fn[2]["st_value"] == 0 and fn[2]["st_info"]["type"] == "STT_FUNC", "symbol")
    placed = verify_body(raw, fields, target)
    V["rejects"](verify_body, raw, fields, target, BASE+1)
    for i, r in enumerate(fields):
        wrong = fields.copy()
        wrong[i] = dict(r, addend=r["addend"]+1)
        V["rejects"](verify_body, raw, wrong, target)
    for i in range(len(raw)):
        V["rejects"](verify_body, raw, fields, V["flip"](target, i))
    cfi = lib.cfi(node, frame, fn)
    lsda = bytes.fromhex(cfi["lsda"])
    sites = V["sites"](lsda, 0)
    for i in range(len(lsda)):
        V["rejects"](V["sites"], V["flip"](lsda, i), 0)
    calls = {r["offset"]: lib.follow(fs, fn, r) for r in fields
             if r["kind"] == 4 and r["symbol"] != "_Unwind_Resume"}
    check(calls[519] is calls[688], "both drop edges")
    sizes = [f[3].data_size for f in calls.values()]
    check(sizes == ([415, 1689, 377, 845, 845] if alternate else
                    [425, 676, 377, 695, 695]), "specializations")
    result = dict(start=BASE, end=frame["end"], frame=frame, raw=raw.hex(), target=target.hex(),
                  placed=placed.hex(), raw_equal=sum(x == y for x, y in zip(raw, target)),
                  source_offset=0, source_body_sha256=lib.sha(raw), target_sha256=lib.sha(target), flags=lib.DOWN[:],
                  relocations=fields, data=data, initializer=init.data().hex(), path=path.decode(),
                  cfi=cfi, sites=sites, sizes=sizes)
    if alternate:
        drop = calls[519]
        h = V["compare_helper"](node, frames, DROP, drop, [lib.FREE]*4+[0x646ebc0, 0x64df830],
                                [9]*4+[2, 9], ["_rjem_sdallocx"]*4+["anon.", "unwrap_failed"])
        h["locations"] = V["literals"](node, drop, tables, h["relocations"])
        check(h["locations"]["0x646ebc0"][1:] == [600, 48], "navigate location")
        result["drop"] = h
    else:
        result["active"] = lib.compare(node, frames, PLAN[0], calls[241])
        result["helpers"] = V["helpers"](node, frames, fs, fn, refs, tables)
    return result


def cases(up, src):
    body = src[src.index("use std::collections::BTreeSet;"):]
    bounds = (V["OLD"]/"bounds.rs").read_text(encoding="utf-8").replace(
        "(0..=201).map(key)", "(0..=201).map(|i| (key(i), ()))"
    ).replace("assert_eq!(s.jailed, expected)", "assert!(s.jailed.keys().eq(expected.iter()))")
    force = (HERE/"cases.rs").read_text(encoding="utf-8").replace("BTreeSet::new()", "BTreeMap::new()")
    force = force.replace("insert(keep)", "insert(keep, ())").replace("insert(stale)", "insert(stale, ())")
    force = force.replace("[keep].into()", "[(keep, ())].into()").replace(".contains(", ".contains_key(")
    cold = body.replace("LazyLock::new(String::new)", "LazyLock::new(initialize)")
    with lib.tempfile.TemporaryDirectory(dir="work") as tmp:
        for code, cfg in [(body+bounds, []), (cold+force, []), (cold+force, ["--cfg", "poison"])]:
            (Path(tmp)/"cases.rs").write_text(up+code, encoding="utf-8")
            lib.subprocess.run(lib.RUST+cfg+["cases.rs"], cwd=tmp, check=True)
            print(lib.subprocess.check_output(["./cases"], cwd=tmp, text=True).strip())


def build_delta(records, bodies_sha, census_sha):
    r, = records
    check((r["start"], r["end"]) == (BASE, BASE+706) and r["source_body_sha256"] == bodies_sha
          and lib.sha(place(bytes.fromhex(r["raw"]), r["relocations"])) == r["target_sha256"], "record")
    doc, body = [str(Path("research/work-items")/HERE.name/f) for f in ("census.json", "bodies.bin")]
    row = dict(id=WINDOW_PREFIX, target="node115", component="staking", start=BASE, end=r["end"],
               label="Restore staking jail membership after loading state (0x3c374e0)",
               target_body_sha256=r["target_sha256"], evidence=doc,
               source_kind="Rust 1.95.0 ThinLTO, unit-valued jailed tree projection",
               source=dict(path=body, offset=0, encoding="binary", length=706, body_sha256=bodies_sha),
               boundary_basis="Full #115 FDE, Rust STT_FUNC, caller at 0x3c1292b, CFI and LSDA",
               relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[row], evidence_sha256={doc: census_sha, body: bodies_sha})


def main():
    node, frames = V["inputs"]()
    up, src = (V["OLD"]/"bridge.rs").read_text(encoding="utf-8"), projection()
    primary = compare(node, frames, up, src, False)
    check(primary == compare(node, frames, up, src, False), "primary repeat")
    control = src.replace(".iter().map(|(key, _)| key)", ".keys()")
    fn, = lib.build(up, control)[0]["restore"]
    other = fn[3].data()
    check(len(other) == 722 and other[280:283].hex() == "4088fa", "keys control")
    lib.DOWN[:] = [x.replace("units=16", "units=5").replace("limit=50", "limit=85") for x in lib.DOWN]
    alt = compare(node, frames, up, src, True)
    check(alt == compare(node, frames, up, src, True), "alternate repeat")
    check(alt["raw"] == primary["raw"] and alt["cfi"] == primary["cfi"], "same caller")
    out = dict(node=V["DIGEST"], bridge_sha256=lib.sha(up.encode()), source_sha256=lib.sha(src.encode()),
               slots={hex(k): hex(v) for k, v in V["SLOTS"].items()}, records=[primary],
               alternate=alt, keys_control=other.hex())
    packet, body = HERE/"census.json", HERE/"bodies.bin"
    if sys.argv[1:] == ["--write"]:
        packet.write_text(json.dumps(out, indent=2)+"\n", encoding="utf-8")
        body.write_bytes(bytes.fromhex(primary["raw"]))
    check(json.loads(packet.read_text(encoding="utf-8")) == out and body.read_bytes().hex() == primary["raw"], "saved")
    build_delta([primary], lib.sha(body.read_bytes()), lib.sha(packet.read_bytes()))
    print(out["node"])
    print("0x3c374e0", primary["raw_equal"], "raw, 706 placed, CFI extra nops", primary["cfi"]["extra_nops"])
    print("15 shifted addends, shifted start, 706 target byte flips and 52 LSDA flips rejected")
    print("Two builds each. Direct callee lengths", primary["sizes"], alt["sizes"], "keys control", len(other))
    print("Primary 0x451d9a0", primary["active"]["raw_equal"], "raw, 425 placed")
    for h in primary["helpers"] + [alt["drop"]]:
        print(hex(h["frame"]["start"]), h["equal"], "raw,", len(h["target"])//2, "placed")
    cases(up, src)


if __name__ == "__main__":
    main()
