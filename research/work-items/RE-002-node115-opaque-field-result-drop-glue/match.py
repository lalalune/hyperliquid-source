"""Rebuild the drop-glue harness and compare its bodies with complete node #115 FDEs.
  match.py --build     compile each harness/specs/*.py on its own, keep its objects in OUT/specs/<spec>/objects
  match.py --match     compare compiled bodies with uncompared .text FDEs; write bodies.bin and windows.json
  match.py --register  write the shard from windows.json and pin the evidence digests
  match.py --check     recompute every record of windows.json from bodies.bin and the target
OUT is work/<packet name> or $DROPGLUE_OUT. The captured binary is only read."""
import argparse, bisect, collections, hashlib, json, os, re, shutil, struct, subprocess, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent; ROOT = HERE.parents[2]; REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools")); sys.path.insert(0, str(HERE))
from byte_progress import compare, load_registry
from elf_index import sections
from fde_extents import fde_extents
import objfile
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"; ELF = "artifacts/node/115/hl-node"
OUT = Path(os.environ.get("DROPGLUE_OUT", ROOT / "work" / HERE.name)); MIN = 40
PREFIX = "node115-dropglue-"; SHARD = "research/byte-windows/dep-rust-core-drop-glue.json"
h256 = lambda b: hashlib.sha256(b).hexdigest()
FAMILIES = (("io::error::Error>", r"io(\.\.|::)error(\.\.|::)Error"), ("dying_next", r"dying_next"),
            ("btree::map::IntoIter", r"(?i)btree|IntoIter"), ("btree::map::BTreeMap", r"(?i)btree"),
            ("vec_deque::VecDeque", r"(?i)vec_?deque|L1Map row"), ("panic_in_cleanup", r"panic_in_cleanup"))
FIELDS = ("offset", "kind", "width", "addend")
def equal(b, tb, rels): return compare(b, tb, [{k: r[k] for k in FIELDS} for r in rels])

class Target:
    def __init__(self):
        self.d = (ROOT / ELF).read_bytes(); assert h256(self.d) == SHA
        secs = [s for s in sections(self.d) if s["address"]]; by = {s["name"]: s for s in secs}
        self.rng = sorted((s["address"], s["size"], s["offset"]) for s in secs if s["type"] != 8)
        self.fde = {f["start"]: f["end"] for f in fde_extents(self.d)[1] if f["section"] == ".text"}
        self.ptr, self.imp = {}, {}
        for rn in (".rela.dyn", ".rela.plt"):
            s = by.get(rn)
            for p in range(s["offset"], s["offset"] + s["size"], 24) if s else ():
                va, i, a = struct.unpack_from("<QQq", self.d, p)
                if i & 0xffffffff == 8: self.ptr[va] = a
                else:
                    o = by[".dynstr"]["offset"] + struct.unpack_from("<I", self.d, by[".dynsym"]["offset"] + 24 * (i >> 32))[0]
                    self.imp[va] = self.d[o:self.d.index(b"\0", o)].decode()
        self.win = {}; self.iv = []
        for w in load_registry(ROOT)["windows"]:
            if w["target"] != "node115": continue
            self.win[w["start"]] = w
            if not w["evidence"].startswith(REL + "/"): self.iv.append((w["start"], w["end"]))
        self.iv.sort(); self.st = [x[0] for x in self.iv]
    def free(self, a, b):
        i = bisect.bisect_right(self.st, a)
        return not ((i and self.iv[i - 1][1] > a) or (i < len(self.iv) and self.iv[i][0] < b))
    def at(self, va, n):
        i = bisect.bisect_right(self.rng, (va, 1 << 62, 0)) - 1; a, size, o = self.rng[i]
        return self.d[o + va - a:o + va - a + n] if a <= va and va + n <= a + size else b""
    def plt(self, va):
        b = self.at(va, 16)
        for k in (0, 4):
            if b[k:k + 2] == b"\xff\x25": return self.imp.get(va + k + 6 + struct.unpack_from("<i", b, k + 2)[0])

def node_sizes(body):
    """Constants of `mov esi, imm32`: the leaf and internal node sizes a BTree dying_next frees."""
    return sorted({struct.unpack_from("<I", body, m.start() + 1)[0] for m in re.finditer(rb"\xbe..\0\0", body, re.S)})

def check(t, va, rels):
    """Relocation destinations of one window: list of rows, or None when a reference contradicts the target."""
    rows = []
    for r in rels:
        o, sym = r["offset"], r["symbol"]; dest = va + o - r["addend"] + struct.unpack("<i", t.at(va + o, 4))[0]
        row = {"offset": o, "symbol": sym, "va": hex(dest)}
        if r["kind"] in (9, 41, 42):
            if dest in t.imp:
                if t.imp[dest] != sym: return None
                rows.append({**row, "status": "import name equal"}); continue
            if dest not in t.ptr: return None
            dest = t.ptr[dest]; row["through_slot"] = hex(dest)
        if "table" in r:
            for i, off in enumerate(r["table"]):
                b = t.at(dest + 4 * i, 4)
                if len(b) != 4 or dest + struct.unpack("<i", b)[0] != va + off: return None
            rows.append({**row, "status": "jump table equal", "entries": len(r["table"])}); continue
        w = t.win.get(dest); label = w["label"] if w else ""
        if sym.startswith("_rjem_"):
            if sym.replace("_rjem_je_", "_rjem_") not in label: return None
            rows.append({**row, "status": "allocator window", "window": w["id"]}); continue
        if t.plt(dest):
            if t.plt(dest) != sym: return None
            rows.append({**row, "status": "plt import equal"}); continue
        if dest not in t.fde: return None
        fam = next((f for f in FAMILIES if f[0] in sym), None); agree = bool(w and fam and re.search(fam[1], label))
        if w: row["window"] = w["id"]
        if fam and fam[0] in ("io::error::Error>", "panic_in_cleanup", "dying_next") and not agree: return None
        if "node_sizes" in r:
            if node_sizes(t.at(dest, t.fde[dest] - dest)) != r["node_sizes"]: return None
            row["node_sizes"] = r["node_sizes"]
        row["status"] = "registered callee of the same family" if agree else "callee registered under another label" if w else "callee not registered"
        rows.append(row)
    return rows

def build():
    """Each file in harness/specs is compiled on its own: inlining depends on which other types share the crate.
    Every spec gets a fresh directory under OUT/specs; only objects written by that build are kept."""
    for spec in sorted((HERE / "harness/specs").glob("*.py")):
        h = OUT / "specs" / spec.stem
        assert not h.exists(), "use an empty DROPGLUE_OUT: " + str(h)
        shutil.copytree(HERE / "harness", h); (h / "src").mkdir(exist_ok=True); (h / "objects").mkdir()
        subprocess.run([sys.executable, "gen.py", "specs/" + spec.name], cwd=h, check=True)
        env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=str(OUT / "target"))
        deps = OUT / "target/release/deps"
        # Snapshot the shared target dir: an mtime window (the old
        # time.time() - 1) also captures the previous spec's objects
        # when this build finishes within a second of it, and those
        # stale objects are then kept as this spec's. Only objects
        # this build created or rewrote are this spec's.
        before = {p: (p.stat().st_mtime_ns, p.stat().st_size)
                  for p in sorted(deps.glob("dg-*.dg.*-cgu.*.rcgu.o"))} if deps.is_dir() else {}
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked"], cwd=h, env=env, check=True)
        new = [p for p in sorted(deps.glob("dg-*.dg.*-cgu.*.rcgu.o"))
               if before.get(p) != (p.stat().st_mtime_ns, p.stat().st_size)]
        assert new, "no objects from " + spec.name
        for p in new: shutil.copy(p, h / "objects" / p.name.split(".", 2)[2])

def compiled():
    out = {}; obs = [objfile.Obj(p.read_bytes(), p.parent.parent.name + "/" + p.name) for p in sorted((OUT / "specs").glob("*/objects/*.o"))]
    fn = {nm: b for ob in obs for k, nm, b, r in ob.funcs() if "dying_next" in nm}
    for ob in obs:
        for k, nm, b, rels in ob.funcs():
            name = objfile.demangle(nm)
            if not name.startswith("core::ptr::drop_in_place<") or len(b) < MIN: continue
            rr = []
            for o, kind, s, a in rels:
                snm, st, sx, val, size = ob.sym[s]; r = {"offset": o, "kind": kind, "width": 4, "addend": a, "symbol": objfile.demangle(snm) or snm}
                if st == 3 and 0 < sx < len(ob.sh) and not ob.code(sx):
                    base = val + a + 4; r["symbol"] = "jump table"; r["addend"] = -4; tab = []
                    for q, qt, qs, qa in ob.rel.get(sx, []):
                        if q < base: continue
                        off = ob.sym[qs][3] + qa - 4 * len(tab) - ob.sym[k][3]
                        if q != base + 4 * len(tab) or qt != 2 or ob.sym[qs][2] != ob.sym[k][2] or not 0 <= off < len(b): break
                        tab.append(off)
                    r["table"] = tab
                elif st == 3:
                    s = next((i for i, y in enumerate(ob.sym) if y[1] == 2 and y[2] == sx and y[3] == val + a + 4), s)
                    if ob.sym[s][1] == 3: r["kind"] = None
                    r["symbol"] = objfile.demangle(ob.sym[s][0]); r["addend"] = -4
                if "dying_next" in r["symbol"]: r["node_sizes"] = node_sizes(fn[ob.sym[s][0]])
                rr.append(r)
            if any(r["kind"] not in (2, 4, 9, 41, 42) or r.get("table") == [] for r in rr): continue
            out.setdefault((len(b), b, json.dumps(rr, sort_keys=True)), name)
    return out

def unwrap(n):
    while True:
        m = re.search(r"\b([QS])" + "<" + r"(\d+),", n)
        if not m: return n
        depth, j, cut = 1, m.end(), None
        while depth:
            c = n[j]
            if c == "<": depth += 1
            elif c == ">": depth -= 1
            elif c == "," and depth == 1: cut = j
            j += 1
        if m.group(1) == "Q": parts = [m.group(2), n[m.end():j - 1], "0"]
        else: parts = [m.group(2), n[m.end():cut], n[cut + 1:j - 1]]
        f = ["[u64; " + parts[0] + "]"] if parts[0] != "0" else []
        f.append(parts[1])
        if parts[2] != "0": f.append("[u64; " + parts[2] + "]")
        n = n[:m.start()] + "repr" + chr(40) + "C" + chr(41) + " " + chr(40) + ", ".join(f) + chr(41) + n[j:]

def short(name):
    n = name[len("core::ptr::drop_in_place<"):-1].replace("dg::", "").replace("_usize", "")
    for a, b in (("alloc::collections::vec_deque::", ""), ("alloc::collections::btree::map::", ""), ("core::result::", ""), ("core::option::", ""),
                 ("alloc::string::", ""), ("alloc::vec::", ""), ("alloc::boxed::", ""), ("rmp_serde::decode::Error", "rmp_serde Error"), ("serde_json::error::Error", "serde_json Error")): n = n.replace(a, b)
    n = re.sub(r"\bP<(\d+)>", r"[u64; \1]", re.sub(r"\bO<(\d+),\d+>", r"Droppable<[u64; \1]>", n))
    n = re.sub(r"\bK20\b", "[u8; 20]", n)
    return unwrap(re.sub(r"\bL1<", "L1Map<", n))

def opaque_label(name, rr):
    """Name a field T when the body only calls its drop: the code then fixes where T sits, not what it is."""
    pre = "core::ptr::drop_in_place<"
    for x in rr:
        sym = x.get("symbol", "")
        if sym.startswith(pre + "dg::") and sym.endswith(">"):
            inner = sym[len(pre):-1]
            if inner in name[len(pre):-1]:
                return short(name.replace(inner, "T")) + " where T is a field whose drop is an out-of-line call"
    return short(name)

def match():
    t = Target(); cand = collections.defaultdict(list)
    for (n, b, rr), name in compiled().items(): cand[n].append((name, b, json.loads(rr)))
    blob = b""; at = {}; recs = []; refused = []
    for va, end in sorted(t.fde.items()):
        n = end - va
        if n not in cand or not t.free(va, end): continue
        tb = t.at(va, n); hits = []; nq = 0
        for name, b, rr in cand[n]:
            if not equal(b, tb, rr)["relocation_qualified"]: continue
            nq += 1; rows = check(t, va, rr)
            if rows is not None: hits.append((sum("another" in x["status"] for x in rows), len(name), name, b, rr, rows))
        if not hits:
            if nq: refused.append({"start": hex(va), "bytes": n, "qualified_bodies": nq})
            continue
        _, _, name, b, rr, rows = min(hits, key=lambda h: h[:3]); key = h256(b)
        if key not in at: at[key] = len(blob); blob += b
        recs.append({"start": va, "end": end, "type": opaque_label(name, rr), "agreeing_types": len({h[2] for h in hits}), "source_offset": at[key],
                     "source_body_sha256": key, "target_body_sha256": h256(tb), "raw_equal_bytes": equal(b, tb, rr)["raw_equal_bytes"], "relocations": rr, "destinations": rows})
    st = collections.Counter(x["status"] for r in recs for x in r["destinations"])
    s = {"windows": len(recs), "bytes": sum(r["end"] - r["start"] for r in recs), "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in recs),
         "distinct_bodies": len(at), "destinations": dict(sorted(st.items())), "refused_contradicted_reference": len(refused), "refused_bytes": sum(r["bytes"] for r in refused)}
    (HERE / "bodies.bin").write_bytes(blob)
    (HERE / "windows.json").write_text(json.dumps({"schema_version": 1, "target_sha256": SHA, "summary": s, "refused": refused, "records": recs}, separators=(",", ":")) + "\n")
    print(json.dumps(s, indent=1)); print("bodies.bin", h256(blob))

def recheck():
    t = Target(); doc = json.loads((HERE / "windows.json").read_text()); blob = (HERE / "bodies.bin").read_bytes(); n = 0
    for r in doc["records"]:
        size = r["end"] - r["start"]; b = blob[r["source_offset"]:r["source_offset"] + size]; tb = t.at(r["start"], size)
        assert t.fde[r["start"]] == r["end"] and h256(b) == r["source_body_sha256"] and h256(tb) == r["target_body_sha256"]
        c = equal(b, tb, r["relocations"]); assert c["relocation_qualified"] and c["raw_equal_bytes"] == r["raw_equal_bytes"]
        rows = check(t, r["start"], r["relocations"]); assert rows is not None and [x["va"] for x in rows] == [x["va"] for x in r["destinations"]], hex(r["start"])
        n += size
    assert n == doc["summary"]["bytes"]; print("rechecked", len(doc["records"]), "windows", n, "bytes"); return t, doc, blob

def register():
    doc = json.loads((HERE / "windows.json").read_text()); ev = REL + "/windows.json"; src = REL + "/bodies.bin"; ws = []
    for i, r in enumerate(doc["records"]):
        ws.append({"id": PREFIX + "%x" % r["start"], "label": "core (rustc 1.95.0) drop_in_place::<" + r["type"] + "> [layout-equivalent type; payload types and owner not identified]",
            "component": "foundation", "dependency": "rust-core", "target": "node115", "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
            "source": {"path": src, "encoding": "binary", "offset": r["source_offset"], "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
            "source_kind": "rustc 1.95.0 compiler object (layout-equivalent harness)", "boundary_basis": "Complete .eh_frame .text FDE and whole compiled function",
            "evidence": ev, "relocations": {"path": ev, "pointer": ["records", i, "relocations"]}})
    p = ROOT / SHARD; old = json.loads(p.read_text())["windows"] if p.exists() else []
    ws = sorted([w for w in old if w["evidence"] != ev] + ws, key=lambda w: w["start"])
    p.write_text(json.dumps({"schema_version": 1, "windows": ws}, separators=(",", ":")) + "\n")
    q = ROOT / "research/byte-windows.json"; reg = json.loads(q.read_text())
    if SHARD not in reg["shards"]: reg["shards"].append(SHARD)
    for x in (ev, src): reg["evidence_sha256"][x] = h256((ROOT / x).read_bytes())
    raw = q.read_text(); fmt = {"indent": 2} if raw.startswith("{\n") else {"separators": (",", ":")}
    q.write_text(json.dumps(reg, ensure_ascii=False, **fmt) + "\n"); print("registered", len(doc["records"]))

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    for f in ("build", "match", "register", "check"): ap.add_argument("--" + f, action="store_true")
    a = ap.parse_args()
    if a.build: build()
    if a.match: match()
    if a.register: register()
    if a.check: recheck()
