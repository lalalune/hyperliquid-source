"""RE-002 node 115: rayon 1.10.0 bridge_producer_consumer::helper of a parallel for_each over a slice of 0x120-byte items,
run nested inside a parallel for_each over a slice of 0x200-byte elements (node 115 0x29f8f40 and 0x29fb4b0).

--build          cargo +1.95.0 build --release --offline --locked of probe/ (bin, jemalloc, thin LTO, overflow checks,
                 codegen-units 2 from probe/Cargo.toml), RUSTFLAGS -C save-temps -C symbol-mangling-version=v0; for every
                 entry of PROBES take the one post-ThinLTO object function whose symbol contains all of its tokens into
                 bodies.bin / bodies.json.
--units-control  the same build with CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 and 8; prints the body lengths.
--match          compare every complete .text FDE of a body length with that body (relocation fields masked),
                 resolve relocation destinations and write windows.json. --register also writes the shard.
Static only: the captured node binary is read, never executed.
"""
import bisect, csv, glob, hashlib, importlib.util, json, os, shutil, struct, subprocess, sys
from pathlib import Path
sys.path.insert(0, "tools")
from byte_progress import compare, load_registry

HERE = Path("research/work-items/RE-002-i11389-p12-rayon-slice-helper")

BASE = "research/work-items/RE-001-node115-foundation-vecdeque-insert-variants/build.py"
_spec = importlib.util.spec_from_file_location("vdinsert_base", BASE)
base = importlib.util.module_from_spec(_spec)
_argv, sys.argv = sys.argv, sys.argv[:1]
_spec.loader.exec_module(base)
sys.argv = _argv
ELF, SHA = base.ELF, base.SHA
SHARD = "research/byte-windows/deps-p12-rayon-slice-helper.json"
TARGETS = (0x29F8F40, 0x29FB4B0)  # the two node copies; compared even though they are not relocation-qualified
PREFIX = "node115-p12-rayon-slice-helper-"

PROBES = [
    dict(key="slice_for_each_helper", tokens=("_RINvNvNtNtC", "24bridge_producer_consumer6helper", "5slice4Item", "7slice_a"), anchor=0x29F8F40,
         label="rayon 1.10.0 unmatched same-extent candidate: bridge_producer_consumer::helper<IterProducer<T>, ForEachConsumer<F>> for a parallel for_each over a slice "
               "of 0x120-byte items, run inside a parallel for_each over 0x200-byte elements; the fold calls the out-of-line closure "
               "body with the captured reference and the item, the in_worker fast path is inlined "
               "[layout-equivalent stand-in: repr(C) Item [u64; 36], Outer { items: Vec<Item>, pad }, closure body a stand-in; "
               "the two node copies differ only in call destinations]",
         anchor_note="0x29f8f40: closure 0x2425d20, join closure 0x2954de0, cold 0x295ae00, cross 0x295e9f0, called from the outer "
                     "helper 0x29f89a0 under exchange 0x2bdf8f0; copy 0x29fb4b0: join closure 0x29582e0"),
]


def compile_probe(units, target):
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(target),
               RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0")
    if units:
        env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = str(units)
    shutil.rmtree(target, ignore_errors=True)
    cmd = ["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "--manifest-path", str(HERE / "probe/Cargo.toml")]
    subprocess.run(cmd, check=True, env=env)
    fns = dict()
    for o in sorted(glob.glob(str(target / "release/deps/rayon_slice_probe-*.rayon_slice_probe.*-cgu.*.rcgu.o"))):
        fns.update(base.obj_functions(o, "7slice_a"))
    out = {}
    for p in PROBES:
        hits = [n for n in fns if all(t in n for t in p["tokens"])]
        if len(hits) != 1:
            raise SystemExit("probe %s: %d symbols match %r" % (p["key"], len(hits), p["tokens"]))
        out[p["key"]] = (hits[0],) + fns[hits[0]]
    return out


def build(units=0, write=True):
    target = Path(os.environ.get("TMPDIR", "work")).resolve() / ("p12-rayon-slice-helper-target-%d" % units)
    fns = compile_probe(units, target)
    shutil.rmtree(target, ignore_errors=True)
    if not write:
        print("codegen-units", units, "bodies", {k: len(v[1]) for k, v in fns.items()})
        return
    blob, recs = b"", []
    for p in PROBES:
        nm, body, rels = fns[p["key"]]
        for r in rels:
            if r["kind"] == 22:
                r["relaxation"] = "gottpoff-ie-le"  # R_X86_64_GOTTPOFF: the static link rewrites IE mov to LE mov-imm
        recs.append(dict(key=p["key"], symbol=nm, offset=len(blob), length=len(body),
                         body_sha256=hashlib.sha256(body).hexdigest(), relocations=rels))
        blob += body
    (HERE / "bodies.bin").write_bytes(blob)
    rustc = subprocess.run(["rustc", "+1.95.0", "-V"], capture_output=True, text=True).stdout.strip()
    meta = dict(rustc=rustc, recipe="cargo build --release --offline --locked of probe/ (bin, jemalloc, thin LTO, overflow-checks, opt-level 3, codegen-units 2), "
                "RUSTFLAGS -C save-temps -C symbol-mangling-version=v0; post-ThinLTO objects of the bin", bodies=recs)
    (HERE / "bodies.json").write_text(json.dumps(meta, indent=1) + chr(10), encoding="utf-8")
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
    reg = json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))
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
    bodies = {b["key"]: b for b in json.loads((HERE / "bodies.json").read_text(encoding="utf-8"))["bodies"]}
    records, controls, anchors = [], [], {}
    for p in PROBES:
        b = bodies[p["key"]]
        n = b["length"]
        src = blob[b["offset"]:b["offset"] + n]
        for s, e in allf:
            if e - s != n:
                continue
            t = img.rd(s, n)
            try:
                res = compare(src, t, b["relocations"])
            except ValueError:  # another 423-byte function: its bytes at the TLS site are not the psABI rewrite
                continue
            if not res["relocation_qualified"] and s not in TARGETS:
                continue
            dests = [destination(img, s, r, fde_starts) for r in b["relocations"]]
            assert all(d.get("fde_start", True) for d in dests), hex(s)
            for d in dests:
                if d["va"] is not None and d["kind"] == 4:
                    d["registered_window_at_destination"] = at.get(int(d["va"], 16))
            comp = {k: res[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_bytes",
                                        "equal_non_relocation_bytes", "raw_equal", "relocation_qualified")}
            rec = {"id": PREFIX + "%x" % s, "start": s, "end": e, "probe": p["key"], "anchor": s == p["anchor"],
                   "body": b["symbol"], "source_offset": b["offset"], "source_body_sha256": b["body_sha256"],
                   "target_body_sha256": hashlib.sha256(t).hexdigest(), "comparison": comp,
                   "relocations": [{k: r[k] for k in ("offset", "kind", "width", "addend", "relaxation") if k in r} for r in b["relocations"]],
                   "relocation_destinations": dests}
            anchors[p["key"]] = anchors.get(p["key"], False) or rec["anchor"]
            if overlaps(s, e):
                rec["id"] = None
                rec["registered_by"] = sorted(w["id"] for w in node if w["start"] < e and s < w["end"])
                controls.append(rec)
            else:
                records.append(rec)
    assert all(anchors.get(p["key"]) for p in PROBES), anchors
    records.sort(key=lambda r: r["start"])
    summary = {"windows": len(records), "bytes": sum(r["end"] - r["start"] for r in records),
               "raw_equal_bytes": sum(r["comparison"]["raw_equal_bytes"] for r in records),
               "by_probe": {p["key"]: sum(1 for r in records if r["probe"] == p["key"]) for p in PROBES},
               "already_registered_controls": len(controls)}
    out = {"schema_version": 1, "work_item": "RE-001", "target": ELF, "target_sha256": SHA,
           "probes": [{k: (hex(v) if k == "anchor" else v) for k, v in p.items()} for p in PROBES],
           "summary": summary, "records": records, "already_registered_controls": controls,
           "captured_binary_executed": False}
    (HERE / "windows.json").write_text(json.dumps(out, indent=1) + chr(10), encoding="utf-8")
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
        ws.append({"id": r["id"], "label": label, "component": "exchange", "dependency": "vendored-crates",
                   "target": "node115", "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                   "source": {"path": str(HERE / "bodies.bin"), "encoding": "binary", "offset": so, "length": n,
                              "body_sha256": hashlib.sha256(blob[so:so + n]).hexdigest()},
                   "source_kind": "rustc 1.95.0 compiler object (layout-equivalent harness; one body compared with two node copies that differ only in call destinations)",
                   "boundary_basis": "Complete .eh_frame .text FDE of the same length; same instruction sequence, stack-slot offsets differ (not relocation-qualified)",
                   "evidence": ev, "relocations": {"path": ev, "pointer": ["records", i, "relocations"]}})
    Path(SHARD).write_text(json.dumps({"schema_version": 1, "windows": ws}, separators=(",", ":"), ensure_ascii=False) + chr(10), encoding="utf-8")
    if SHARD not in reg["shards"]:
        reg["shards"].append(SHARD)
    reg["evidence_sha256"][ev] = hashlib.sha256((HERE / "windows.json").read_bytes()).hexdigest()
    reg["evidence_sha256"][str(HERE / "bodies.bin")] = hashlib.sha256(blob).hexdigest()
    Path("research/byte-windows.json").write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False) + chr(10), encoding="utf-8")


def diff():
    """Print every instruction whose bytes differ outside relocation fields (capstone, Intel syntax)."""
    import capstone
    B = Path(ELF).read_bytes()
    img = base.Image(B)
    blob = (HERE / "bodies.bin").read_bytes()
    b = json.loads((HERE / "bodies.json").read_text(encoding="utf-8"))["bodies"][0]
    src = blob[b["offset"]:b["offset"] + b["length"]]
    mask = set()
    for r in b["relocations"]:
        mask.update(range(r["offset"], r["offset"] + r.get("width", 4)))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for va in TARGETS:
        t = img.rd(va, len(src))
        offs = [i for i in range(len(src)) if src[i] != t[i] and i not in mask]
        print("%x: %d non-relocation bytes differ at offsets %s" % (va, len(offs), offs))
        mine = list(md.disasm(src, 0))
        for i in md.disasm(t, 0):
            if any(i.address <= o < i.address + i.size for o in offs):
                j = [k for k in mine if k.address == i.address]
                other = (j[0].mnemonic + " " + j[0].op_str) if j else "?"
                print("  +0x%03x  node: %-34s  build: %s" % (i.address, i.mnemonic + " " + i.op_str, other))


if "--diff" in sys.argv:
    diff()
if "--build" in sys.argv:
    build()
if "--units-control" in sys.argv:
    build(4, write=False)
    build(8, write=False)
if "--match" in sys.argv or "--register" in sys.argv:
    match("--register" in sys.argv)
