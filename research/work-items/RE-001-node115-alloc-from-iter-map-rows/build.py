"""RE-001 node 115: Vec::<U>::from_iter over Map<vec::IntoIter<T>, F> rows (rust-alloc generic, owner not established).

--build     cargo +1.95.0 build of this packet (thin LTO, overflow checks, codegen-units 16, jemalloc), then take
            the two SpecFromIterNested::from_iter bodies and their relocations from the post-ThinLTO objects into
            bodies.bin / bodies.json.
--units-control  the same build with codegen-units 1; prints only the from_iter body lengths (negative control).
--match     compare every complete .text FDE of a compiled length with that body (relocation fields masked),
            resolve every relocation destination and write windows.json. --register also writes the shard.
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

HERE = Path("research/work-items/RE-001-node115-alloc-from-iter-map-rows")
BASE = "research/work-items/RE-001-node115-foundation-vecdeque-insert-variants/build.py"
_spec = importlib.util.spec_from_file_location("vdinsert_base", BASE)
base = importlib.util.module_from_spec(_spec)
_argv, sys.argv = sys.argv, sys.argv[:1]
_spec.loader.exec_module(base)
sys.argv = _argv
ELF, SHA = base.ELF, base.SHA
SHARD = "research/byte-windows/rust-alloc-from-iter-map-rows.json"
PREFIX = "node115-fromiter-rows-"
LAYOUTS = {"build": {"u_size": 0x70, "u_align": 16, "adapter": "Map<Enumerate<vec::IntoIter<T>>, F>, 5-word closure"},
           "build8": {"u_size": 0xA8, "u_align": 8, "adapter": "Map<vec::IntoIter<T>, F>, 6-word closure"},
           "build2": {"u_size": 0x168, "u_align": 8, "t_size": 0x148, "adapter": "Map<vec::IntoIter<T2>, F>, 1-word closure"}}
FIXED = ("handle_error", "_rjem_malloc", "panic_in_cleanup", "_Unwind_Resume", "_rjem_sdallocx")


def layout_of(symbol):
    for k in LAYOUTS:
        if "_" + str(len(k)) + k + "0EE9from_iter" in symbol:
            return k
    raise ValueError(symbol)


def compile_probe(units, target):
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(target),
               RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
    shutil.rmtree(target, ignore_errors=True)
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--offline", "--manifest-path", str(HERE / "Cargo.toml"),
                    "--", "-C", "codegen-units=%d" % units], check=True, env=env)
    fns = {}
    for o in sorted(glob.glob(str(target / "release/deps/from_iter_map_rows_probe-*.from_iter_map_rows_probe.*-cgu.*.rcgu.o"))):
        fns.update(base.obj_functions(o, r"spec_from_iter_nested.*from_iter"))
    return fns


def build(units=16, write=True):
    target = Path("work/fromiter-rows-target-%d" % units).resolve()
    fns = compile_probe(units, target)
    shutil.rmtree(target, ignore_errors=True)
    if not write:
        print("codegen-units", units, "from_iter body lengths", sorted(len(v[0]) for v in fns.values()), "target lengths [285, 333, 342]")
        return
    blob, recs = b"", []
    for nm in sorted(fns, key=layout_of):
        body, rels = fns[nm]
        recs.append({"symbol": nm, "layout": layout_of(nm), "offset": len(blob), "length": len(body),
                     "body_sha256": hashlib.sha256(body).hexdigest(), "relocations": rels})
        blob += body
    assert sorted(r["layout"] for r in recs) == sorted(LAYOUTS), recs
    (HERE / "bodies.bin").write_bytes(blob)
    rustc = subprocess.run(["rustc", "+1.95.0", "-V"], capture_output=True, text=True).stdout.strip()
    meta = {"rustc": rustc, "recipe": "cargo rustc --release --locked (thin LTO, overflow-checks, opt-level 3), -C codegen-units=16, "
            "tikv-jemallocator 0.6.0 global allocator, RUSTFLAGS -Csymbol-mangling-version=v0 -Csave-temps; post-ThinLTO objects",
            "bodies": recs}
    (HERE / "bodies.json").write_text(json.dumps(meta, indent=1) + chr(10))
    print("bodies", len(recs), "bytes", len(blob), "lengths", [r["length"] for r in recs])


def fdes():
    rows = csv.DictReader(open("work/index/node-115-fde.tsv"), delimiter=chr(9))
    return [(int(r["start_va"], 16), int(r["end_va"], 16)) for r in rows if r["section"] == ".text"]


def role(symbol):
    for f in FIXED:
        if f in symbol:
            return f
    if "drop_in_place" in symbol:
        return "vec_drop"
    if "4Drop4drop" in symbol:
        return "into_iter_drop"
    if "9into_iter" in symbol:
        return "fold"
    raise ValueError(symbol)


def destination(img, va, r, fde_starts):
    p = va + r["offset"]
    v, = struct.unpack("<i", img.rd(p, 4))
    d = p + v - r["addend"]
    out = {"offset": r["offset"], "kind": r["kind"], "role": role(r["symbol"])}
    if r["kind"] == 9:
        out["got_slot"] = hex(d)
        d = img.relative.get(d)
    out["va"] = None if d is None else hex(d)
    if out["role"] in ("fold", "vec_drop", "into_iter_drop"):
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
    bodies = json.loads((HERE / "bodies.json").read_text())["bodies"]
    records, controls, binding = [], [], None
    for b in bodies:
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
            fx = {d["role"]: d["va"] for d in dests if d["role"] in FIXED}
            binding = binding or {}
            assert _strict_all(binding.get(k, v) == v for k, v in fx.items()), (hex(s), fx, binding)
            binding.update(fx)
            assert _strict_all(d.get("fde_start", True) for d in dests), hex(s)
            for d in dests:
                if d["role"] in ("fold", "vec_drop", "into_iter_drop"):
                    d["registered_window_at_destination"] = at.get(int(d["va"], 16))
            comp = {k: res[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_bytes",
                                        "equal_non_relocation_bytes", "raw_equal", "relocation_qualified")}
            rec = {"id": PREFIX + "%x" % s, "start": s, "end": e, "layout": b["layout"], "body": b["symbol"],
                   "source_offset": b["offset"], "source_body_sha256": b["body_sha256"],
                   "target_body_sha256": hashlib.sha256(t).hexdigest(), "comparison": comp,
                   "relocations": [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in b["relocations"]],
                   "relocation_destinations": dests}
            if overlaps(s, e):
                rec["id"] = None
                rec["registered_by"] = sorted(w["id"] for w in node if w["start"] < e and s < w["end"])
                controls.append(rec)
            else:
                records.append(rec)
    records.sort(key=lambda r: r["start"])
    summary = {"windows": len(records), "bytes": sum(r["end"] - r["start"] for r in records),
               "raw_equal_bytes": sum(r["comparison"]["raw_equal_bytes"] for r in records),
               "by_layout": {k: sum(1 for r in records if r["layout"] == k) for k in LAYOUTS},
               "already_registered_controls": len(controls)}
    out = {"schema_version": 1, "work_item": "RE-001", "target": ELF, "target_sha256": SHA, "layouts": LAYOUTS,
           "fixed_destinations": binding, "summary": summary, "records": records,
           "already_registered_controls": controls, "captured_binary_executed": False}
    (HERE / "windows.json").write_text(json.dumps(out, indent=1) + chr(10))
    if register:
        ev = str(HERE / "windows.json")
        ws = []
        for i, r in enumerate(records):
            so, L = r["source_offset"], LAYOUTS[r["layout"]]
            n = r["end"] - r["start"]
            label = ("alloc (rustc 1.95.0) Vec<U>::from_iter via SpecFromIterNested, T 0x%x bytes, U 0x%x bytes align %d, %s "
                     "[layout-equivalent stand-in; element, output and closure types, fold, Vec<U> drop and IntoIter<T> drop callees not identified; caller unregistered]") % (
                         L.get("t_size", 0x48), L["u_size"], L["u_align"], L["adapter"])
            ws.append({"id": r["id"], "label": label, "component": "foundation", "dependency": "rust-alloc",
                       "target": "node115", "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                       "source": {"path": str(HERE / "bodies.bin"), "encoding": "binary", "offset": so, "length": n,
                                  "body_sha256": hashlib.sha256(blob[so:so + n]).hexdigest()},
                       "source_kind": "rustc 1.95.0 compiler object (layout-equivalent harness)",
                       "boundary_basis": "Complete .eh_frame .text FDE; full body compares relocation-qualified with the compiled body",
                       "evidence": ev, "relocations": {"path": ev, "pointer": ["records", i, "relocations"]}})
        Path(SHARD).write_text(json.dumps({"schema_version": 1, "windows": ws}, separators=(",", ":"), ensure_ascii=False) + chr(10))
        if SHARD not in reg["shards"]:
            reg["shards"].append(SHARD)
        reg["evidence_sha256"][ev] = hashlib.sha256((HERE / "windows.json").read_bytes()).hexdigest()
        reg["evidence_sha256"][str(HERE / "bodies.bin")] = hashlib.sha256(blob).hexdigest()
        Path("research/byte-windows.json").write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False) + chr(10))
    print(json.dumps(summary, indent=1))


if "--build" in sys.argv:
    build()
if "--units-control" in sys.argv:
    build(1, write=False)
if "--match" in sys.argv or "--register" in sys.argv:
    match("--register" in sys.argv)
