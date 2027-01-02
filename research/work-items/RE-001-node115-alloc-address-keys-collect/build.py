"""RE-001 node 115: two Vec<[u8; 20]>::from_iter (SpecFromIterNested) instantiations that collect addresses for BTreeSet<[u8; 20]>.

--build          cargo +1.95.0 build --release --locked --offline of probe/ (bin, jemalloc, thin LTO, overflow checks,
                 codegen-units 16 from probe/Cargo.toml, v0 symbol mangling); for every entry of PROBES take the one
                 post-ThinLTO object function whose symbol contains all of its tokens into bodies.bin / bodies.json.
--units-control  the same build with CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1; prints the body lengths (negative control).
--match          compare every complete .text FDE of a body length with that body (relocation fields masked),
                 resolve relocation destinations and write windows.json. --register also writes the shard.
Static only: the captured node binary is read, never executed.
"""
import bisect, csv, glob, hashlib, importlib.util, json, os, shutil, struct, subprocess, sys
from pathlib import Path


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)

sys.path.insert(0, "tools")
from byte_progress import compare, load_registry

HERE = Path("research/work-items/RE-001-node115-alloc-address-keys-collect")
BASE = "research/work-items/RE-001-node115-foundation-vecdeque-insert-variants/build.py"
_spec = importlib.util.spec_from_file_location("vdinsert_base", BASE)
base = importlib.util.module_from_spec(_spec)
_argv, sys.argv = sys.argv, sys.argv[:1]
_spec.loader.exec_module(base)
sys.argv = _argv
ELF, SHA = base.ELF, base.SHA
SHARD = "research/byte-windows/foundation-address-keys-collect.json"
PREFIX = "node115-address-keys-collect-"

PROBES = [
    dict(key="map_keys", tokens=("14spec_from_iter", "12SpecFromIter", "11keys_of_map"), anchor=0x5BA1DD0,
         component="foundation", dependency="rust-alloc",
         label="alloc (rustc 1.95.0) <Vec<[u8; 20]> as SpecFromIter<_, Map<L1Map<[u8; 20], u64>::IntoIter, |(k, _)| k>>>::from_iter, SpecFromIterNested inlined (first element, then max(4, lower + 1); VecDeque and BTreeMap arms)",
         anchor_note="called only from 0x5345da0 (BTreeSet<[u8; 20]>::from_iter, node115-dcopy-5345da0), which is reached from the helper 0x5b2aa70 through GOT 0x64e5bf0 by many callers; owner component not established. Value type: any 8-byte type without drop glue (u64 stand-in)"),
    dict(key="set_addresses", tokens=("14spec_from_iter", "12SpecFromIter", "16addresses_of_set"), anchor=0x5B885C0,
         component="exchange", dependency="rust-alloc",
         label="alloc (rustc 1.95.0) <Vec<[u8; 20]> as SpecFromIter<_, Map<btree_set::IntoIter<K>, |k| k.addr>>>::from_iter, SpecFromIterNested inlined, K a 48-byte Copy key with an Option-like tag at +0 and the address at +0x18 (stand-in Key48; concrete key type not established)",
         anchor_note="called only from 0x53471d0 and 0x5348fa0 (BTreeSet<[u8; 20]>::from_iter copies), which are called from 0x54cfa90 and 0x54d57b0, two functions whose panic locations name l1/src/exchange/impl_global.rs"),
]


def compile_probe(units, target, probes=None):
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(target),
               RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0")
    if units:
        env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = str(units)
    shutil.rmtree(target, ignore_errors=True)
    cmd = ["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "--manifest-path", str(HERE / "probe/Cargo.toml")]
    subprocess.run(cmd, check=True, env=env)
    fns = dict()
    for o in sorted(glob.glob(str(target / "release/deps/p05_address_keys_collect-*.p05_address_keys_collect.*-cgu.*.rcgu.o"))):
        fns.update(base.obj_functions(o, ""))
    out = {}
    for p in (probes or PROBES):
        hits = sorted(n for n in fns if all(t in n for t in p["tokens"]))
        if len(hits) > 1 and len({fns[h][0] for h in hits}) == 1 and all(h.split(".llvm.")[0] == hits[0].split(".llvm.")[0] for h in hits):
            hits = hits[:1]  # one function under its local name and its .llvm.* alias
        if len(hits) != 1:
            raise SystemExit("probe %s: %d symbols match %r %r" % (p["key"], len(hits), p["tokens"], [(h[-70:], len(fns[h][0])) for h in hits]))
        out[p["key"]] = (hits[0],) + fns[hits[0]]
    return out


def build(units=0, write=True):
    target = Path(os.environ.get("TMPDIR", "work")).resolve() / ("address-keys-collect-target-%d" % units)
    try:
        fns = compile_probe(units, target)
    except SystemExit as e:
        if write:
            raise
        shutil.rmtree(target, ignore_errors=True)
        print("codegen-units", units, "does not reproduce the pair:", e)
        return
    shutil.rmtree(target, ignore_errors=True)
    if not write:
        print("codegen-units", units, "bodies", {k: len(v[1]) for k, v in fns.items()})
        return
    blob, recs = b"", []
    for p in PROBES:
        nm, body, rels = fns[p["key"]]
        recs.append(dict(key=p["key"], symbol=nm, offset=len(blob), length=len(body),
                         body_sha256=hashlib.sha256(body).hexdigest(), relocations=rels))
        blob += body
    (HERE / "bodies.bin").write_bytes(blob)
    rustc = subprocess.run(["rustc", "+1.95.0", "-V"], capture_output=True, text=True).stdout.strip()
    meta = dict(rustc=rustc, recipe="cargo build --release --locked of probe/ (bin, jemalloc, thin LTO, overflow-checks, opt-level 3, codegen-units 16), "
                "RUSTFLAGS -C save-temps -C symbol-mangling-version=v0; post-ThinLTO objects of the bin", bodies=recs)
    (HERE / "bodies.json").write_text(json.dumps(meta, indent=1) + chr(10))
    print("bodies", len(recs), "bytes", len(blob), "lengths", {r["key"]: r["length"] for r in recs})


def fdes():
    rows = csv.DictReader(open("work/index/node-115-fde.tsv"), delimiter=chr(9))
    return [(int(r["start_va"], 16), int(r["end_va"], 16)) for r in rows if r["section"] == ".text"]


def destination(img, va, r, fde_starts):
    p = va + r["offset"]
    v, = struct.unpack("<i", img.rd(p, 4))
    d = p + v - r["addend"]
    out = {"offset": r["offset"], "kind": r["kind"], "symbol": r["symbol"]}
    if r["kind"] == 9:
        out["got_slot"] = hex(d)
        d = img.relative.get(d)
    out["va"] = None if d is None else hex(d)
    if r["kind"] == 4 and r["symbol"] != "_Unwind_Resume":
        out["fde_start"] = d in fde_starts
    return out


def match(register):
    B = Path(ELF).read_bytes()
    assert hashlib.sha256(B).hexdigest() == SHA
    img = base.Image(B)
    reg = json.loads(Path("research/byte-windows.json").read_text())
    node = [w for w in load_registry(".")["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX)]
    at = {w["start"]: w["id"] for w in node}
    iv = sorted((w["start"], w["end"]) for w in node)
    ivs = [s for s, e in iv]

    def overlaps(s, e):
        i = bisect.bisect_left(ivs, e)
        return any(iv[j][1] > s for j in range(max(0, i - 64), i))

    allf = fdes()
    fde_starts = {s for s, e in allf}
    blob = (HERE / "bodies.bin").read_bytes()
    bodies = {b["key"]: b for b in json.loads((HERE / "bodies.json").read_text())["bodies"]}
    records, controls, anchors = [], [], {}
    for p in PROBES:
        b = bodies[p["key"]]
        n = b["length"]
        src = blob[b["offset"]:b["offset"] + n]
        for s, e in allf:
            if e - s != n:
                continue
            t = img.rd(s, n)
            res = compare(src, t, b["relocations"])
            if not res["relocation_qualified"]:
                continue
            dests = [destination(img, s, r, fde_starts) for r in b["relocations"]]
            assert _strict_all(d.get("fde_start", True) for d in dests), hex(s)
            for d in dests:
                if d["va"] is not None and d["kind"] == 4:
                    d["registered_window_at_destination"] = at.get(int(d["va"], 16))
            comp = {k: res[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_bytes",
                                        "equal_non_relocation_bytes", "raw_equal", "relocation_qualified")}
            rec = {"id": PREFIX + "%x" % s, "start": s, "end": e, "probe": p["key"], "anchor": s == p["anchor"],
                   "body": b["symbol"], "source_offset": b["offset"], "source_body_sha256": b["body_sha256"],
                   "target_body_sha256": hashlib.sha256(t).hexdigest(), "comparison": comp,
                   "relocations": [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in b["relocations"]],
                   "relocation_destinations": dests}
            anchors[p["key"]] = anchors.get(p["key"], False) or rec["anchor"]
            if overlaps(s, e):
                rec["id"] = None
                rec["registered_by"] = sorted(w["id"] for w in node if w["start"] < e and s < w["end"])
                controls.append(rec)
            else:
                records.append(rec)
    assert _strict_all(anchors.get(p["key"]) for p in PROBES), anchors
    records.sort(key=lambda r: r["start"])
    summary = {"windows": len(records), "bytes": sum(r["end"] - r["start"] for r in records),
               "raw_equal_bytes": sum(r["comparison"]["raw_equal_bytes"] for r in records),
               "by_probe": {p["key"]: sum(1 for r in records if r["probe"] == p["key"]) for p in PROBES},
               "already_registered_controls": len(controls)}
    out = {"schema_version": 1, "work_item": "RE-001", "target": ELF, "target_sha256": SHA,
           "probes": [{k: (hex(v) if k == "anchor" else v) for k, v in p.items()} for p in PROBES],
           "summary": summary, "records": records, "already_registered_controls": controls,
           "captured_binary_executed": False}
    (HERE / "windows.json").write_text(json.dumps(out, indent=1) + chr(10))
    if register:
        write_shard(reg, records, blob)
    print(json.dumps(summary, indent=1))


def write_shard(reg, records, blob):
    ev = str(HERE / "windows.json")
    by_key = {p["key"]: p for p in PROBES}
    ws = []
    for i, r in enumerate(records):
        p = by_key[r["probe"]]
        so, n = r["source_offset"], r["end"] - r["start"]
        label = p["label"] + "; " + p["anchor_note"]
        ws.append({"id": r["id"], "label": label, "component": p["component"], **({"dependency": p["dependency"]} if p["dependency"] else {}),
                   "target": "node115", "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                   "source": {"path": str(HERE / "bodies.bin"), "encoding": "binary", "offset": so, "length": n,
                              "body_sha256": hashlib.sha256(blob[so:so + n]).hexdigest()},
                   "source_kind": "rustc 1.95.0 compiler object (layout-equivalent harness; one body per shape, compared with every byte-identical copy)",
                   "boundary_basis": "Complete .eh_frame .text FDE; full body compares relocation-qualified with the compiled body",
                   "evidence": ev, "relocations": {"path": ev, "pointer": ["records", i, "relocations"]}})
    Path(SHARD).write_text(json.dumps({"schema_version": 1, "windows": ws}, separators=(",", ":"), ensure_ascii=False) + chr(10))
    if SHARD not in reg["shards"]:
        reg["shards"].append(SHARD)
    reg["evidence_sha256"][ev] = hashlib.sha256((HERE / "windows.json").read_bytes()).hexdigest()
    reg["evidence_sha256"][str(HERE / "bodies.bin")] = hashlib.sha256(blob).hexdigest()
    Path("research/byte-windows.json").write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False) + chr(10))


if "--build" in sys.argv:
    build()
if "--units-control" in sys.argv:
    build(1, write=False)
if "--match" in sys.argv or "--register" in sys.argv:
    match("--register" in sys.argv)
