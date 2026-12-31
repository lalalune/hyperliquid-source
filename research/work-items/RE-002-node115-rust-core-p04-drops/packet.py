"""RE-002 node 115: drop glue on the rust-core-p04 list, rebuilt from recovered state types.

--build     cargo build of harness/ (rustc 1.95.0, release, overflow checks, ThinLTO, jemalloc; 16, 1, 4 and 64 codegen units).
--match     with --build: compare each core/alloc function of the post-ThinLTO objects with every complete .text FDE
            that no other packet covers, resolve every relocation against node memory, write bodies.bin and windows.json.
--trim      drop records whose extent another packet registered in the meantime, repack bodies.bin, refresh the counts.
--register  write the registry shard and the evidence digests from windows.json.
--verify    recompare windows.json and bodies.bin with the captured bytes (no compiler needed).
The captured binary is read, never executed. Run from the repository root.
"""
import bisect, collections, hashlib, json, os, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REL = str(HERE.relative_to(ROOT))
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]
from byte_progress import compare, load_registry

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ELF = ROOT / "artifacts/node/115/hl-node"
SHARD = "research/byte-windows/rust-core-p04-drops.json"
PREFIX = "node115-p04-drop-"
BINS = sorted(p.stem for p in (HERE / "harness/src/bin").glob("*.rs"))
MIN_BYTES = 40
PROFILES = ["release", "cgu1", "cgu4", "cgu64"]  # 16, 1, 4 and 64 codegen units
SKIP = ("tikv", ".std-", "compiler_builtins", "addr2line", "gimli", "miniz", ".object-")
# Uncompared functions allocated to this work item; an unresolved callee is accepted only for these.
PART = {int(x, 16) for x in (HERE / "allocation.txt").read_text().split()}
digest = lambda b: hashlib.sha256(b).hexdigest()


def build():
    tgt = Path(os.environ.get("P04_TARGET", ROOT / "work/p04-drops-target"))
    sysroot = subprocess.run(["rustc", "+1.95.0", "--print", "sysroot"], capture_output=True, text=True, check=True).stdout.strip()
    commit = next(l.split()[1] for l in subprocess.run(["rustc", "+1.95.0", "-vV"], capture_output=True, text=True, check=True).stdout.splitlines() if l.startswith("commit-hash"))
    remap = "--remap-path-prefix=%s/lib/rustlib/src/rust=/rustc/%s" % (sysroot, commit)  # keep std panic paths as shipped when rust-src is installed
    env = dict(os.environ, CARGO_TARGET_DIR=str(tgt), RUSTFLAGS="-C save-temps " + remap)
    out = []
    for prof in PROFILES:
        for old in (tgt / prof / "deps").glob("*.rcgu.o"): old.unlink()
        for b in BINS: (HERE / "harness/src/bin" / (b + ".rs")).touch()
        subprocess.run(["cargo", "+1.95.0", "build", "--profile", prof, "--locked"], cwd=HERE / "harness", env=env, check=True)
        out += [p for b in BINS for p in sorted((tgt / prof / "deps").glob(b + "-*.rcgu.o")) if not any(x in p.name for x in SKIP)]
    return out


# Closure bodies whose legacy symbol drops the generic arguments: admitted only at the address named here, with the
# instance written out (harness/src/bin/deq.rs builds it; the row type is a layout-equivalent stand-in).
GENERIC = "core::ops::function::impls::<impl core::ops::function::FnMut<A> for &mut F>::call_mut"
NAMES = {0x2aa2510: "drop_in_place of a node startup struct (callers in node startup futures 0x2af0660 / 0x2cbbbe0): a tail value behind 8 bytes of cell state (std Mutex<P> stand-in) dropped first, then Vec<u8> @0x20, a node115-base lock registration @0x140 (Drop through GOT 0x64e1088), two 0x2a8-byte values @0x168/@0x410, Option of a record with a 48-byte-bucket hash table (None in a nanosecond field) @0x38; P = Option<(Arc<_>, Vec<u8>)> (layout stand-ins; harness/src/bin/eng.rs)",
         0x2c8e280: "drop_in_place of a node startup struct (callers in node startup futures 0x2af0660 / 0x2cbbbe0): a tail value behind 8 bytes of cell state (std Mutex<P> stand-in) dropped first, then Vec<u8> @0x20, a node115-base lock registration @0x140 (Drop through GOT 0x64e1088), two 0x2a8-byte values @0x168/@0x410, Option of a record with a 48-byte-bucket hash table (None in a nanosecond field) @0x38; P = Option<(Arc<_>, Vec<u8>)> (layout stand-ins; harness/src/bin/eng.rs)",
         0x2aa5eb0: "drop_in_place of a node startup struct (callers in node startup futures 0x2af0660 / 0x2cbbbe0): a tail value behind 8 bytes of cell state (std Mutex<P> stand-in) dropped first, then Vec<u8> @0x20, a node115-base lock registration @0x140 (Drop through GOT 0x64e1088), two 0x2a8-byte values @0x168/@0x410, Option of a record with a 48-byte-bucket hash table (None in a nanosecond field) @0x38; P = (Vec<u8>, Vec<u32>, 56 B, Option<anyhow-style thin error>) (layout stand-ins; harness/src/bin/eng.rs)",
         0x2c90c60: "drop_in_place of a node startup struct (callers in node startup futures 0x2af0660 / 0x2cbbbe0): a tail value behind 8 bytes of cell state (std Mutex<P> stand-in) dropped first, then Vec<u8> @0x20, a node115-base lock registration @0x140 (Drop through GOT 0x64e1088), two 0x2a8-byte values @0x168/@0x410, Option of a record with a 48-byte-bucket hash table (None in a nanosecond field) @0x38; P = (Vec<u8>, Vec<u32>, 56 B, Option<anyhow-style thin error>) (layout stand-ins; harness/src/bin/eng.rs)",
         0x29dff80: "<&mut cloned::clone_try_fold<Row, (), ControlFlow<NeverShortCircuit<()>>, <Take<ByRefSized<Cloned<"
         "vec_deque::Iter<Row>>>>>::try_fold::check<..>>::{closure#0} as FnMut>::call_mut, the take path of "
         "<VecDeque<Row> as Clone>::clone (0x24eca10), Row of 0x38 bytes",
         0x29deff0: "<&mut clone_try_fold closure as FnMut>::call_mut, the take path of <VecDeque<Row> as Clone>::clone for a 0x48-byte row (16 bytes, an enum of VecDeque or BTreeMap with 20-byte keys, 24 bytes; layout stand-in in harness/src/bin/ring48.rs)",
         0x561f860: "<&mut clone_try_fold closure as FnMut>::call_mut, the take path of <VecDeque<Row> as Clone>::clone for a 0x48-byte row (16 bytes, an enum of VecDeque or BTreeMap with 20-byte keys, 24 bytes; layout stand-in in harness/src/bin/ring48.rs)",
         0x29df330: "<&mut F as FnMut>::call_mut, the second clone_try_fold closure of the same <VecDeque<Row> as Clone>::clone, 0x48-byte row (layout stand-in in harness/src/bin/ring48.rs)",
         0x2abfeb0: "drop_in_place of an async fn future of node/src/evm_kvs.rs owning Option<Vec<(Box<[u8]>, Box<[u8]>)>> and a String, awaiting a two-level nested future (layout stand-ins; harness/src/bin/kv.rs)",
         0x2ac4d80: "drop_in_place of a three-level nested async fn future (one caller, 0x2adcda1; harness/src/bin/fut.rs)",
         0x2ac4e20: "drop_in_place of an async fn future owning Option<[db_router::Table; 3]>, an Option<axum RouterInner>, a Vec<[u8; 16]> and an Arc<()> (harness/src/bin/tables.rs)",
         0x2ca8240: "drop_in_place of an async fn future owning Option<[db_router::Table; 3]>, an Option<axum RouterInner>, a Vec<[u8; 16]> and an Arc<()> (harness/src/bin/tables.rs)",
         0x2a97d80: "drop_in_place of a 0x2b0-byte state struct (layout stand-ins): a k256 SigningKey, three BTreeSets of 20-byte keys, three Arcs and five out-of-line fields (harness/src/bin/cons.rs)",
         0x2c86020: "drop_in_place of a 0x2b0-byte state struct (layout stand-ins): a k256 SigningKey, three BTreeSets of 20-byte keys, three Arcs and five out-of-line fields (harness/src/bin/cons.rs)",
         0x2aa1c40: "drop_in_place of the greeting-read future of the node/src/connections.rs:224 stream handlers (polled inline by 0x2accee0 / 0x2ad0db0): an async fn taking a net-utils Stream that awaits Stream::read_greeting with a description String scoped to the read, then one further operation (net-utils Stream and read path; stand-in second operation; harness/src/bin/grt.rs)",
         0x2a9e0f0: "drop_in_place of the boxed connection-listener future of node/src/connections.rs (Box<dyn Future> vtable drop slot; poll 0x2ad5980, panic location node/src/connections.rs:192): an async move block capturing a tokio TcpListener wrapper, an enum of two Arcs and two values, four Arcs, three Arcs and Option<(Arc, Arc)> moved into a per-connection context, awaiting an accept future (layout stand-ins; harness/src/bin/lsn.rs)",
         0x2a9fca0: "drop_in_place of the boxed connection-listener future of node/src/connections.rs (Box<dyn Future> vtable drop slot; poll 0x2ad6560, panic location node/src/connections.rs:192): an async move block capturing a tokio TcpListener wrapper, an enum of two Arcs and two values, four Arcs, three Arcs and Option<(Arc, Arc)> moved into a per-connection context, awaiting an accept future (layout stand-ins; harness/src/bin/lsn.rs)",
         0x2a95520: "drop_in_place of a 0xb70-byte consensus state struct (callers in node/src/consensus/state.rs 0x2af77f0 / 0x2e1b6b0 and node startup futures; layout stand-ins): L1Maps of 0x60-, 0x20- and 0x38-byte rows, a Vec of 0x178-byte rows, an Option<Arc> record, a k256 SigningKey, four Arcs, two pointer handles and ten out-of-line fields (harness/src/bin/a95.rs)",
         0x2c83b40: "drop_in_place of a 0xb70-byte consensus state struct (callers in node/src/consensus/state.rs 0x2af77f0 / 0x2e1b6b0 and node startup futures; layout stand-ins): L1Maps of 0x60-, 0x20- and 0x38-byte rows, a Vec of 0x178-byte rows, an Option<Arc> record, a k256 SigningKey, four Arcs, two pointer handles and ten out-of-line fields (harness/src/bin/a95.rs)",
         0x2dd8f00: "drop_in_place of a 0xb70-byte consensus state struct (callers in node/src/consensus/state.rs 0x2af77f0 / 0x2e1b6b0 and node startup futures; layout stand-ins): L1Maps of 0x60-, 0x20- and 0x38-byte rows, a Vec of 0x178-byte rows, an Option<Arc> record, a k256 SigningKey, four Arcs, two pointer handles and ten out-of-line fields (harness/src/bin/a95.rs)"}
FIRST_PARTY = {0x2aa2510: "node-runtime", 0x2c8e280: "node-runtime", 0x2aa5eb0: "node-runtime", 0x2c90c60: "node-runtime", 0x2abfeb0: "node-runtime", 0x2ac4d80: "node-runtime", 0x2ac4e20: "node-runtime", 0x2ca8240: "node-runtime", 0x2a97d80: "node-runtime", 0x2c86020: "node-runtime", 0x2a95520: "consensus", 0x2c83b40: "node-runtime", 0x2dd8f00: "consensus", 0x2a9e0f0: "node-runtime", 0x2a9fca0: "node-runtime", 0x2aa1c40: "node-runtime"}  # first-party future glue: owning component, no dependency tag


def label(d):
    for b in BINS: d = d.replace(b + "::common::", "").replace(b + "::", "")
    return d


def owner(d):
    if d.startswith("core::ptr::drop_in_place<serde_json") or d.startswith("core::ptr::drop_in_place<std::"): return None
    if d.startswith("core::ptr::drop_in_place<"): return "rust-core"
    if d.startswith(("<alloc::", "alloc::")): return "rust-alloc"
    if d == GENERIC: return "rust-core"


def classify(h):
    """Reference state of one candidate: equal, open (callee body not reproduced) or None (contradicted)."""
    dest = collections.defaultdict(set); state = "equal"
    for r in h["resolution"]:
        if r["outcome"] == "equal": continue
        if not (r["detail"].startswith("callee ") or r["detail"] in ("unsized code symbol", "section offset in code")): return None
        dest[r["symbol"] or r["offset"]].add(r["field_target"]); state = "open"
    named = {s: d for s, d in dest.items() if isinstance(s, str)}
    if any(len(d) != 1 for d in named.values()) or len({next(iter(d)) for d in named.values()}) != len(named): return None
    return state


def summary(recs):
    size = lambda x: {"windows": len(x), "bytes": sum(r["end"] - r["start"] for r in x)}
    return {**size(recs), "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in recs),
        "every_reference_equal": size([r for r in recs if r["references"] == "equal"]),
        "some_callee_not_reproduced": size([r for r in recs if r["references"] == "open"])}


def others():
    return sorted((w["start"], w["end"]) for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX))


def trim():
    doc = json.loads((HERE / "windows.json").read_text()); old = (HERE / "bodies.bin").read_bytes()
    iv = others(); st = [x[0] for x in iv]; blob = b""; at = {}; recs = []
    for r in doc["records"]:
        i = bisect.bisect_right(st, r["start"])
        if (i and iv[i - 1][1] > r["start"]) or (i < len(iv) and iv[i][0] < r["end"]): print("covered by another packet:", hex(r["start"])); continue
        b = old[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]
        if b not in at: at[b] = len(blob); blob += b
        recs.append({**r, "source_offset": at[b]})
    doc["records"] = recs; doc["summary"] = {**doc["summary"], **summary(recs)}
    (HERE / "bodies.bin").write_bytes(blob); (HERE / "windows.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(json.dumps(doc["summary"], indent=1, sort_keys=True))


def match(paths):
    import relnode
    from relobj import members, demangle, strip
    node = relnode.Node(); objs = [o for p in paths for o in members(p)]; lk = relnode.Linker(node, objs, label)
    iv = others(); st = [x[0] for x in iv]
    def free(a, b):
        i = bisect.bisect_right(st, a)
        return not ((i and iv[i - 1][1] > a) or (i < len(iv) and iv[i][0] < b))
    by = collections.defaultdict(list)
    for a, b in node.fde.items():
        if free(a, b): by[b - a].append(a)
    seen = set(); best = {}; contradicted = set(); unresolved = set()
    for ob in objs:
        for k, nm, body, rels in ob.funcs():
            lab = label(demangle(nm)); own = owner(lab)
            if not own or len(body) not in by or len(body) < MIN_BYTES: continue
            m = bytearray(body)
            for o, *_ in rels: m[o:o + 4] = bytes(4)
            if (nm, bytes(m)) in seen: continue
            seen.add((nm, bytes(m)))
            for va in by[len(body)]:
                if lab == GENERIC and va not in NAMES: continue
                rows, why = lk.fields(body, rels, va)
                if rows is None: continue
                lk.ctx = {(id(ob), ob.sym[k][2]): va - ob.sym[k][3]}
                res = []
                for r, s, t, slot in rows:
                    oc, dt = lk.resolve(ob, s, t, slot, 0, r["addend"])
                    res.append({"offset": r["offset"], "outcome": oc, "detail": label(dt), "symbol": strip(ob.sym[s][0]), "field_target": t})
                h = {"label": NAMES.get(va, lab), "dependency": None if va in FIRST_PARTY else own, "binary": ob.name.split("-")[0], "relocations": [r for r, *_ in rows], "resolution": res}
                h["references"] = classify(h)
                if not h["references"]: contradicted.add(va); continue
                if h["references"] == "open" and va not in PART: unresolved.add(va); continue
                rank = (h["references"] != "equal", sum(x["outcome"] != "equal" for x in res), lab)
                if va not in best or rank < best[va][0]: best[va] = (rank, h, body)
    blob = b""; at = {}; recs = []
    for va in sorted(best):
        _, h, b = best[va]; n = len(b)
        if b not in at: at[b] = len(blob); blob += b
        c = compare(b, node.at(va, n), h["relocations"]); assert c["relocation_qualified"]
        recs.append({"id": PREFIX + "%x" % va, "start": va, "end": va + n, "source_offset": at[b], "source_body_sha256": digest(b),
            "target_body_sha256": digest(node.at(va, n)), "raw_equal_bytes": c["raw_equal_bytes"], **h})
    doc = {"schema_version": 1, "work_item": "RE-002", "target_sha256": SHA, "captured_binary_executed": False, "binaries": BINS,
        "summary": {**summary(recs), "rejected_addresses": {"every_candidate_contradicted": len(contradicted - unresolved - set(best)),
            "callee_not_reproduced_outside_allocation": len(unresolved - set(best))}}, "records": recs}
    (HERE / "bodies.bin").write_bytes(blob); (HERE / "windows.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(json.dumps(doc["summary"], indent=1, sort_keys=True))


def register():
    doc = json.loads((HERE / "windows.json").read_text()); ws = []
    for i, r in enumerate(doc["records"]):
        note = "every reference resolves to an equal body, import or data" if r["references"] == "equal" else "callee bodies not reproduced: " + ", ".join(sorted({hex(x["field_target"]) for x in r["resolution"] if x["outcome"] != "equal"}))
        fp = FIRST_PARTY.get(r["start"])
        ws.append({"id": r["id"], "label": ("%s, rustc 1.95.0 [layout stand-in types; %s]" % (r["label"][:300], note)) if fp else
            "%s (rustc 1.95.0) %s [layout-equivalent representative types; %s]" % ({"rust-core": "core", "rust-alloc": "alloc"}.get(r["dependency"], r["dependency"]), r["label"][:300], note),
            "component": fp or "foundation", **({} if fp else {"dependency": r["dependency"]}), "target": "node115", "start": r["start"], "end": r["end"],
            "target_body_sha256": r["target_body_sha256"],
            "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"], "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
            "source_kind": "rustc 1.95.0 post-ThinLTO compiler object (layout-equivalent harness)",
            "boundary_basis": "Complete .eh_frame .text FDE and complete compiled function",
            "evidence": REL + "/windows.json", "relocations": {"path": REL + "/windows.json", "pointer": ["records", i, "relocations"]}})
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": ws}, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n")
    p = ROOT / "research/byte-windows.json"; reg = json.loads(p.read_text())
    if SHARD not in reg["shards"]: reg["shards"].append(SHARD)
    for f in ("windows.json", "bodies.bin"): reg["evidence_sha256"][REL + "/" + f] = digest((HERE / f).read_bytes())
    p.write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n")
    print("registered", len(ws))


def listing():
    for r in json.loads((HERE / "windows.json").read_text())["records"]:
        bad = sorted({(hex(x["field_target"]), x["detail"][:150]) for x in r["resolution"] if x["outcome"] != "equal"})
        print(hex(r["start"]), r["end"] - r["start"], r["raw_equal_bytes"], r["references"], r["binary"], r["label"][:160], *("\n    " + " ".join(b) for b in bad))


def verify():
    """Recheck every record and one corrupted copy; returns windows, bytes, raw-equal bytes, rejected corruptions."""
    import relnode
    assert digest(ELF.read_bytes()) == SHA
    node = relnode.Node(); doc = json.loads((HERE / "windows.json").read_text()); blob = (HERE / "bodies.bin").read_bytes()
    tot = [0, 0, 0, 0]
    for r in doc["records"]:
        a, n = r["start"], r["end"] - r["start"]; b = blob[r["source_offset"]:r["source_offset"] + n]; t = node.at(a, n)
        assert node.fde[a] == r["end"] and digest(b) == r["source_body_sha256"] and digest(t) == r["target_body_sha256"], r["id"]
        c = compare(b, t, r["relocations"]); assert c["relocation_qualified"] and c["raw_equal_bytes"] == r["raw_equal_bytes"], r["id"]
        assert classify(r) == r["references"], r["id"]
        mask = {x["offset"] + k for x in r["relocations"] for k in range(-3, 4)}
        bad = bytearray(t); bad[next(i for i in range(n) if i not in mask)] ^= 255
        tot = [tot[0] + 1, tot[1] + n, tot[2] + c["raw_equal_bytes"], tot[3] + (not compare(b, bytes(bad), r["relocations"])["relocation_qualified"])]
    return tuple(tot)


if __name__ == "__main__":
    paths = build() if "--build" in sys.argv else sorted(Path(os.environ["P04_OBJECTS"]).glob("*.o")) if "P04_OBJECTS" in os.environ else None
    if "--match" in sys.argv: match(paths)
    if "--trim" in sys.argv: trim()
    if "--list" in sys.argv: listing()
    if "--register" in sys.argv: register()
    if "--verify" in sys.argv: print("windows %d bytes %d raw-equal %d corrupted copies rejected %d" % verify())
