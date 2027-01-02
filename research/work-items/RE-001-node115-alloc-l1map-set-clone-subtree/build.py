"""RE-001 node 115: BTreeMap clone_subtree for a key-only map of 64-byte keys (a pair of L1Maps) and for a u64-keyed map
whose 40-byte value holds such an L1Map (std alloc generics, layout-equivalent stand-in types).

--build          cargo +1.95.0 build --release --locked --offline of probe/ (bin, jemalloc, thin LTO, overflow checks,
                 codegen-units 8 from probe/Cargo.toml); for every entry of PROBES take the one post-ThinLTO object
                 function whose symbol contains all of its tokens into bodies.bin / bodies.json.
--units-control  the same build with CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1; prints the body lengths.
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

HERE = Path("research/work-items/RE-001-node115-alloc-l1map-set-clone-subtree")
BASE = "research/work-items/RE-001-node115-foundation-vecdeque-insert-variants/build.py"
_spec = importlib.util.spec_from_file_location("vdinsert_base", BASE)
base = importlib.util.module_from_spec(_spec)
_argv, sys.argv = sys.argv, sys.argv[:1]
_spec.loader.exec_module(base)
sys.argv = _argv
ELF, SHA = base.ELF, base.SHA
SHARD = "research/byte-windows/rust-alloc-l1map-set-clone-subtree.json"
PREFIX = "node115-set-clone-subtree-"

PROBES = [
    dict(key="clone_subtree_p2", tokens=("13clone_subtree", "2P2uNtNt"), anchor=0x5236AA0,
         label="alloc (rustc 1.95.0) BTreeMap<K, V>::clone::clone_subtree, K = 64-byte pair of L1Maps cloned and dropped out of line, "
               "V zero-sized [layout-equivalent stand-in K = P2 {L1Map<u64, u64>, L1Map<u64, [u64; 3]>}, V = (); the four #115 copies "
               "are byte-identical outside relocations and call different K clone / K drop copies, so K is not identified]",
         anchor_note="copies 0x521f930, 0x52273c0, 0x522d510, 0x5236aa0; callers are sysroot generics (owners.tsv.gz lead sysroot:alloc)"),
    dict(key="clone_subtree_v40", tokens=("13clone_subtreeyNtCs", "3V40NtNt"), anchor=0x521E020,
         label="alloc (rustc 1.95.0) BTreeMap<u64, V>::clone::clone_subtree, V = 40 bytes {flag byte, L1Map<K, ()>} with K as in the "
               "P2 key-only map [layout-equivalent stand-in V = V40 {b: bool, a: L1Map<P2, ()>}; the inner VecDeque clone, BTreeMap "
               "clone_subtree and drops are calls]",
         anchor_note="copies 0x521e020 (inner clone_subtree 0x522d510) and 0x521e620 (inner 0x521f930)"),
    dict(key="clone_subtree_v72", tokens=("13clone_subtreeyNtCs", "3V72NtNt"), anchor=0x5230E20,
         label="alloc (rustc 1.95.0) BTreeMap<u64, V>::clone::clone_subtree, V = 72 bytes {two-variant Result-like enum with a 32-byte "
               "payload in variant 0 (std Result clone shape), L1Map<K2, V2> with 96-byte entries} [layout-equivalent stand-in V = V72 "
               "{o: Result<[u8; 32], ()>, a: L1Map<P2, [u64; 4]>}; the inner VecDeque clone, BTreeMap clone_subtree and drops are calls]",
         anchor_note="copies 0x5210640 and 0x5230e20; both call the inner clone_subtree 0x522afe0 (registered), their VecDeque clones differ "
                     "(0x5856880, 0x584e2e0)"),
    dict(key="clone_subtree_vb", tokens=("13clone_subtree", "2VBNtNt"), anchor=0x5227DB0,
         label="alloc (rustc 1.95.0) BTreeMap<[u8; 20], V>::clone::clone_subtree, V = 40 bytes {L1Map<[u8; 20], [u64; 3]> at +0, u64 at "
               "+0x20, the u64 declared first} [layout-equivalent stand-in V = VB {n: u64, m: L1Map<[u8; 20], [u64; 3]>}; the inner VecDeque "
               "clone, BTreeMap clone_subtree and drops are calls]",
         anchor_note="inner clone_subtree 0x523b5b0 and VecDeque clone 0x58328b0 (both registered); declaring the map first gives 1690 B"),
    dict(key="clone_subtree_a20_v40", tokens=("13clone_subtreeAhj14_", "3V40NtNt"), anchor=0x5213F40,
         label="alloc (rustc 1.95.0) BTreeMap<[u8; 20], V>::clone::clone_subtree, V = 40 bytes {flag byte, L1Map<K, ()>} with K as in the "
               "P2 key-only map [layout-equivalent stand-in K = [u8; 20], V = V40 {b: bool, a: L1Map<P2, ()>}; the inner VecDeque clone, "
               "BTreeMap clone_subtree and drops are calls]",
         anchor_note="inner clone_subtree 0x52273c0 (registered, this packet) and VecDeque clone 0x584eee0 (registered)"),
    dict(key="clone_subtree_a32_v72", tokens=("13clone_subtreeAhj20_", "3V72NtNt"), anchor=0x521BDC0,
         label="alloc (rustc 1.95.0) BTreeMap<[u8; 32], V>::clone::clone_subtree, V = 72 bytes {L1Map<K2, V2> with 96-byte entries at +0, "
               "two-variant Result-like enum with a 32-byte payload at +0x20} [layout-equivalent stand-in K = [u8; 32], V = V72 "
               "{o: Result<[u8; 32], ()>, a: L1Map<P2, [u64; 4]>}; inner clones and drops are calls]",
         anchor_note="inner clone_subtree 0x521a4f0 and VecDeque clone 0x58396d0 (both registered)"),
    dict(key="clone_subtree_a32_w8", tokens=("13clone_subtreeAhj20_", "2W8NtNt"), anchor=0x5220460,
         label="alloc (rustc 1.95.0) BTreeMap<[u8; 32], V>::clone::clone_subtree, V = 72 bytes {Result-like enum, tag byte at +0 and "
               "8-aligned 32-byte payload at +8, L1Map<K2, V2> with 96-byte entries at +0x28} [layout-equivalent stand-in K = [u8; 32], "
               "V = W8 {o: Result<[u64; 4], ()>, a: L1Map<[u64; 4], P2>}; inner clones and drops are calls]",
         anchor_note="inner clone_subtree 0x5226870 and VecDeque clone 0x5849e20 (both registered)"),
    dict(key="clone_subtree_a64_w8b", tokens=("13clone_subtreeAhj40_", "3W8bNtNt"), anchor=0x5223AE0,
         label="alloc (rustc 1.95.0) BTreeMap<[u8; 64], V>::clone::clone_subtree, V = 72 bytes {Result-like enum, tag byte at +0 and "
               "8-aligned 32-byte payload at +8, L1Map<K2, V2> with 96-byte entries at +0x28} [layout-equivalent stand-in K = [u8; 64], "
               "V = W8b {o: Result<[u64; 4], ()>, a: L1Map<[u32; 8], P2>}; inner clones and drops are calls]",
         anchor_note="inner clone_subtree 0x5225e10 and VecDeque clone 0x5848700 (both registered)"),
    dict(key="clone_subtree_epoch", tokens=("13clone_subtree", "2BENtB", "2ESNtNt"), anchor=0x52346E0,
         label="alloc (rustc 1.95.0) BTreeMap<BridgeEpoch, EpochState>::clone::clone_subtree layout: u64 keys, 48-byte values {L1Map<[u8; 32], "
               "V2> at +0, 12-byte time (i32, u32, u32) at +0x20} [layout-equivalent stand-in K = BE(u64), V = ES {v: L1Map<[u8; 32], VS>, "
               "t: Tm {d: i32, s: u32, f: u32}} after the EpochState of RE-001-node115-p06-epochstate-collect; inner clones and drops are calls]",
         anchor_note="drop callees carry the registered alt_state_decode EpochState / BTreeMap<BridgeEpoch, EpochState> labels (0x51c1a00, "
                     "0x51b2b80); inner clone_subtree 0x523c910 and VecDeque clone 0x5842a30 (both registered)"),
    dict(key="clone_subtree_a20_r1", tokens=("13clone_subtreeAhj14_", "2R1NtNt"), anchor=0x5228440,
         label="alloc (rustc 1.95.0) BTreeMap<[u8; 20], V>::clone::clone_subtree, V = 32 bytes {BTreeSet<[u8; 20]> at +0, u64 at +0x18} "
               "[layout-equivalent stand-in V = R1 {s: BTreeSet<[u8; 20]>, n: u64}; the inner set clone_subtree and drops are calls]",
         anchor_note="inner key-only clone_subtree 0x521b4d0 (registered); a (BTreeSet, u64) tuple gives 1,349 B"),
    dict(key="clone_subtree_a32_pw", tokens=("13clone_subtreeAhj20_", "2PWNtNt"), anchor=0x5235990,
         label="alloc (rustc 1.95.0) BTreeMap<[u8; 32], V>::clone::clone_subtree, V = 128 bytes cloned and dropped out of line, whose drop "
               "frees two byte buffers (+0, +0x18) and a ring-or-tree map of 40-byte rows (+0x30) [layout-equivalent stand-in V = PW {a: Vec<u8>, "
               "b: Vec<u8>, c: L1Map<u64, [u64; 4]>, d: [u64; 6]} with a never-inlined Clone and compiler drop glue]",
         anchor_note="V clone 0x51f9480 (not registered), V drops 0x51c41a0 / 0x4c32ee0, BTreeMap drop 0x51b3990 (registered label: alt_state_decode "
                     "BTreeMap<User, Proposal>)"),
    dict(key="clone_subtree_a20_vt", tokens=("13clone_subtreeAhj14_", "2VTNtNt"), anchor=0x5232E10,
         label="alloc (rustc 1.95.0) BTreeMap<[u8; 20], V>::clone::clone_subtree, V = 184 bytes cloned and dropped out of line, whose drop "
               "frees an enum with a set variant (+0), two byte buffers and a ring-or-tree map of 72-byte rows (+0x50) [layout-equivalent stand-in "
               "V = VT {rel: Rel, name: String, desc: String, us: L1Map<[u8; 20], [u64; 6]>, tail: [u64; 9]} with a never-inlined Clone]",
         anchor_note="V clone 0x51d10d0 (not registered); its drops 0x4c30c00 / 0x51c1320 carry registered alt_state_decode trackers::Vault labels"),
    dict(key="clone_subtree_k12_vecw4", tokens=("13clone_subtree", "3K12", "2W4E"), anchor=0x5220C10,
         label="alloc (rustc 1.95.0) BTreeMap<K, Vec<E>>::clone::clone_subtree, K = 12 bytes align 4 copied, E = 32 bytes align 8 cloned "
               "element by element (Clone, not Copy) [layout-equivalent stand-in K = K12([u32; 3]) Copy, E = W4([u64; 4]) derived Clone; "
               "the leaf stores the 24-byte values at +8 and the keys at +0x110 because rustc orders the LeafNode arrays by alignment]",
         anchor_note="unwind drop 0x5248880 (registered BTreeMap drop); key and value types not identified"),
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
    for o in sorted(glob.glob(str(target / "release/deps/p05_set_clone_subtree-*.p05_set_clone_subtree.*-cgu.*.rcgu.o"))):
        fns.update(base.obj_functions(o, "13clone_subtree"))
    out = {}
    for p in PROBES:
        hits = [n for n in fns if all(t in n for t in p["tokens"])]
        if len(hits) != 1:
            raise SystemExit("probe %s: %d symbols match %r" % (p["key"], len(hits), p["tokens"]))
        out[p["key"]] = (hits[0],) + fns[hits[0]]
    return out


def build(units=0, write=True):
    target = Path(os.environ.get("TMPDIR", "work")).resolve() / ("alloc-set-clone-subtree-target-%d" % units)
    fns = compile_probe(units, target)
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
    meta = dict(rustc=rustc, recipe="cargo build --release --locked of probe/ (bin, jemalloc, thin LTO, overflow-checks, opt-level 3, codegen-units 8), "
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
        ws.append({"id": r["id"], "label": label, "component": "foundation", "dependency": "rust-alloc",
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
