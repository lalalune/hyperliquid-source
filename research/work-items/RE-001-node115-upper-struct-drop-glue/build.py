"""RE-001 node #115: drop glue of first-party structs (curated layout classes), upper half of .text.

--build: compile harness/ with rustc 1.95.0 (ThinLTO, jemalloc, -C save-temps) under codegen-units 16 and 1;
         extract every drop_in_place::<hl_sdg_bin::S*> body and its relocations into bodies.bin / bodies.json.
--match: compare every unregistered complete .text FDE in the upper half of .text against each compiled body of
         the same length; write windows.json. --register also writes the registry shard.
Static only: the captured node binary is read, never executed.
"""
import bisect, csv, hashlib, json, struct, subprocess, sys, os, re, glob
from pathlib import Path
sys.path.insert(0, "tools")
from byte_progress import compare, load_registry

HERE = Path("research/work-items/RE-001-node115-upper-struct-drop-glue")
ELF = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/byte-windows/foundation-struct-drop-glue.json"
PREFIX = "node115-structdrop-"
CGUS = (16, 1)
MIN_LEN = 16  # shorter bodies are bare tail-call thunks: a jmp to any FDE start would qualify
ROLES = (("btree", "btree"), ("vec_deque", "vec_deque"), ("alloc..vec..Vec", "vec"))
PATTERN = r"drop_in_place.*hl_sdg_bin\.\.S[A-Z]+"
BINDING_SOURCES = {
    "_rjem_sdallocx": "research/work-items/RE-001-node115-upper-l1map-drop-variants/windows.json",
    "_Unwind_Resume": "research/work-items/RE-001-node115-foundation-vec-drop-variants/windows.json",
    "4core9panicking16panic_in_cleanup": "research/work-items/RE-001-node115-foundation-vec-drop-variants/windows.json",
}


def obj_functions(path, pattern):
    b = Path(path).read_bytes()
    shoff, = struct.unpack_from("<Q", b, 40); shnum, shstr = struct.unpack_from("<HH", b, 60)
    sh = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + 64 * i) for i in range(shnum)]
    def name(tab, off): return b[tab + off:b.index(0, tab + off)].decode()
    names = [name(sh[shstr][4], s[0]) for s in sh]
    symtab = next(i for i, s in enumerate(sh) if s[1] == 2); strtab = sh[symtab][6]
    syms = []
    for k in range(sh[symtab][5] // 24):
        st_name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", b, sh[symtab][4] + 24 * k)
        syms.append((name(sh[strtab][4], st_name), info, shndx, value, size))
    out = {}
    for nm, info, shndx, value, size in syms:
        if info % 16 != 2 or not re.search(pattern, nm): continue
        s = sh[shndx]; body = b[s[4] + value:s[4] + value + size]
        rels = []
        for r in sh:
            if r[1] == 4 and r[7] == shndx:
                for k in range(r[5] // 24):
                    off, inf, add = struct.unpack_from("<QQq", b, r[4] + 24 * k)
                    if value <= off < value + size:
                        sym = syms[inf // 2**32]
                        rels.append({"offset": off - value, "kind": inf % 2**32, "width": 4, "addend": add,
                                     "symbol": sym[0] or names[sym[2]]})
        out[nm] = (body, sorted(rels, key=lambda x: x["offset"]))
    return out



def build():
    fns = {}
    for cgu in CGUS:
        tgt = Path(os.environ.get("SDG_TARGET", "work/structdrop-target") + "-cgu%d" % cgu).resolve()
        env = dict(os.environ, CARGO_TARGET_DIR=str(tgt), RUSTFLAGS="-C save-temps", CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(cgu))
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline"], cwd=HERE / "harness", env=env, check=True)
        objs = sorted(glob.glob(str(tgt / "release/deps/hl_sdg_bin-*.hl_sdg_bin.*-cgu.*.rcgu.o")))
        assert objs, "no post-LTO objects"
        for o in objs:
            for nm, (body, rels) in obj_functions(o, PATTERN).items():
                k = (cgu, nm)
                if k in fns:
                    assert fns[k][0] == body, "same symbol compiled differently in two codegen units: " + nm
                fns[k] = (body, rels)
    def cls(nm):
        return re.search(r"hl_sdg_bin\.\.(S[A-Z]+)", nm).group(1)
    blob, recs, seen = b"", [], set()
    for cgu, nm in sorted(fns, key=lambda k: (cls(k[1]), -k[0], k[1])):
        body, rels = fns[(cgu, nm)]
        if (cls(nm), body) in seen:
            continue
        seen.add((cls(nm), body))
        recs.append({"symbol": nm, "class": cls(nm), "codegen_units": cgu, "offset": len(blob), "length": len(body),
                     "body_sha256": hashlib.sha256(body).hexdigest(), "relocations": rels})
        blob += body
    (HERE / "bodies.bin").write_bytes(blob)
    rustc = subprocess.run(["rustc", "+1.95.0", "-V"], capture_output=True, text=True).stdout.strip()
    meta = {"rustc": rustc, "profile": "release, opt-level 3, overflow-checks, ThinLTO, -C save-temps, tikv-jemallocator 0.6.0; "
            "built once with codegen-units 16 and once with codegen-units 1 (CARGO_PROFILE_RELEASE_CODEGEN_UNITS); "
            "bodies identical within a class are kept once",
            "bodies": recs}
    (HERE / "bodies.json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
    print("bodies", len(recs), "bytes", len(blob), "sha256", hashlib.sha256(blob).hexdigest())


def external_bindings():
    out = {}
    for needle, path in BINDING_SOURCES.items():
        vas = set()
        for r in json.loads(Path(path).read_text(encoding="utf-8"))["records"]:
            for d in r["relocation_destinations"]:
                if needle in d["symbol"] and d["same_as_canonical"]:
                    vas.add(d["canonical_va"])
        assert len(vas) == 1, (needle, vas)
        out[needle] = int(vas.pop(), 16)
    return out


def is_internal(sym):
    return "hl_sdg_bin" in sym or sym.startswith(".text.") or "drop_in_place" in sym


def external_of(sym):
    return next((k for k in BINDING_SOURCES if k in sym), None)


def match(register):
    B = Path(ELF).read_bytes(); assert hashlib.sha256(B).hexdigest() == SHA
    text_va, text_off, text_size = 0x1419300, 0x1418300, 0x4fd7700
    mid = text_va + text_size // 2
    def rd(va, n): return B[text_off + va - text_va:text_off + va - text_va + n]
    reg = json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))
    node = [w for w in load_registry(".")["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX)]
    iv = sorted((int(w["start"]), int(w["end"])) for w in node); ivs = [s for s, e in iv]
    by_start = {int(w["start"]): w for w in node}
    def overlaps(s, e):
        i = bisect.bisect_left(ivs, e); return any(iv[j][1] > s for j in range(max(0, i - 64), i))
    rows = csv.DictReader(open("work/index/node-115-fde.tsv"), delimiter="\t")
    fdes = [(int(r["start_va"], 16), int(r["end_va"], 16)) for r in rows if r["section"] == ".text"]
    fde_starts = {s for s, e in fdes}
    blob = (HERE / "bodies.bin").read_bytes()
    bodies = json.loads((HERE / "bodies.json").read_text(encoding="utf-8"))["bodies"]
    binding = external_bindings()
    def dest(va, r):
        P = va + r["offset"]; v, = struct.unpack("<i", rd(P, 4)); return P + v - r["addend"]
    by_len = {}
    for b in bodies:
        by_len.setdefault(b["length"], []).append(b)
    records, rejected = [], {}
    for s, e in fdes:
        n = e - s
        if s < mid or n < MIN_LEN or n not in by_len or overlaps(s, e): continue
        hits = [(b, compare(blob[b["offset"]:b["offset"] + n], rd(s, n), b["relocations"])) for b in by_len[n]]
        hits = [h for h in hits if h[1]["relocation_qualified"]]
        if not hits: continue
        if len(hits) != 1:
            rejected[hex(s)] = "more than one compiled body qualifies"; continue
        b, res = hits[0]
        dests, ok = [], True
        for r in b["relocations"]:
            d = dest(s, r); ext = external_of(r["symbol"]); callee = None
            if ext:
                same = d == binding[ext]; ok = ok and same
            else:
                same = None; ok = ok and d in fde_starts
                w = by_start.get(d)
                if w: callee = {"registered_window": w["id"], "label": w.get("label", "")[:600]}
                for tok, want in ROLES:
                    if tok in r["symbol"].lower() if tok.islower() else tok in r["symbol"]:
                        if w and want not in w.get("label", "").lower():
                            ok = False
                        if w: callee["role"] = want
                        break
            dests.append({"offset": r["offset"], "symbol": r["symbol"], "va": hex(d),
                          "canonical_va": hex(binding[ext]) if ext else None, "same_as_canonical": same,
                          "registered_callee": callee})
        if not ok:
            rejected[hex(s)] = "relocation destination check"; continue
        comp = {k: res[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_bytes",
                                    "equal_non_relocation_bytes", "raw_equal", "relocation_qualified")}
        records.append({"id": PREFIX + "%x" % s, "start": s, "end": e, "class": b["class"], "codegen_units": b["codegen_units"],
                        "body": b["symbol"], "source_offset": b["offset"], "source_body_sha256": b["body_sha256"],
                        "target_body_sha256": hashlib.sha256(rd(s, n)).hexdigest(), "comparison": comp,
                        "relocations": [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in b["relocations"]],
                        "relocation_destinations": dests})
    records.sort(key=lambda r: r["start"])
    calls = [d for r in records for d in r["relocation_destinations"] if d["same_as_canonical"] is None]
    per = {}
    for r in records:
        c = per.setdefault(r["class"], {"windows": 0, "bytes": 0})
        c["windows"] += 1; c["bytes"] += r["end"] - r["start"]
    summary = {"windows": len(records), "bytes": sum(r["end"] - r["start"] for r in records),
               "raw_equal_bytes": sum(r["comparison"]["raw_equal_bytes"] for r in records),
               "per_class": per, "compiled_bodies": len(bodies), "rejected": len(rejected),
               "external_bindings": {k: hex(v) for k, v in binding.items()},
               "internal_call_fields": len(calls), "internal_call_distinct_destinations": len({d["va"] for d in calls}),
               "internal_call_destinations_registered": sum(1 for d in calls if d["registered_callee"]),
               "internal_call_destinations_role_checked": sum(1 for d in calls if d["registered_callee"] and "role" in d["registered_callee"]),
               "min_body_length": MIN_LEN}
    out = {"schema_version": 1, "work_item": "RE-001", "target": ELF, "target_sha256": SHA,
           "scope": "unregistered complete .text FDEs starting at or above the .text midpoint " + hex(mid),
           "summary": summary, "records": records, "rejected": rejected, "captured_binary_executed": False}
    (HERE / "windows.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    if register:
        register_shard(reg, records, blob)
    print(json.dumps(summary, indent=1))


CLASS_LABELS = {
    "SA": "two byte buffers at 0x0 and 0x18 and a BTreeMap at 0x38 (out-of-line BTreeMap drop)",
    "SB": "byte buffers at 0x0 and 0x18 and an L1Map at 0x30 whose rows need drop (out-of-line VecDeque and BTreeMap drops)",
    "SC": "a byte buffer at 0x0 and a buffer of 16-byte rows at 0x18",
    "SD": "a buffer of 8-byte rows at 0x30 and an optional buffer of 32-byte rows at 0x58",
    "SE": "a buffer of 192-byte rows that need drop at 0x0 (out-of-line <Vec<T> as Drop>::drop)",
    "SF": "two plain words and six optional byte buffers at 0x10, 0x28, 0x40, 0x58, 0x70 and 0x88",
}


def register_shard(reg, records, blob):
    ev = str(HERE / "windows.json"); ws = []
    for i, r in enumerate(records):
        so, n = r["source_offset"], r["end"] - r["start"]
        label = ("core (rustc 1.95.0) drop_in_place of a struct with " + CLASS_LABELS[r["class"]] +
                 " [layout-equivalent representative hl_sdg_bin::" + r["class"] + "; type identity, owner and internal callees unverified]")
        ws.append({"id": r["id"], "label": label, "component": "foundation", "dependency": "rust-core",
                   "target": "node115", "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                   "source": {"path": str(HERE / "bodies.bin"), "encoding": "binary", "offset": so, "length": n,
                              "body_sha256": hashlib.sha256(blob[so:so + n]).hexdigest()},
                   "source_kind": "rustc 1.95.0 compiler object (layout-equivalent harness)",
                   "boundary_basis": "Complete .eh_frame .text FDE; full body compares relocation-qualified with exactly one compiled body",
                   "evidence": ev, "relocations": {"path": ev, "pointer": ["records", i, "relocations"]}})
    Path(SHARD).write_text(json.dumps({"schema_version": 1, "windows": ws}, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    if SHARD not in reg["shards"]: reg["shards"].append(SHARD)
    reg["evidence_sha256"][ev] = hashlib.sha256((HERE / "windows.json").read_bytes()).hexdigest()
    reg["evidence_sha256"][str(HERE / "bodies.bin")] = hashlib.sha256(blob).hexdigest()
    Path("research/byte-windows.json").write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")


if "--build" in sys.argv: build()
if "--match" in sys.argv or "--register" in sys.argv: match("--register" in sys.argv)
