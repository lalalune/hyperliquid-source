"""RE-001 node #115: Vec<T> drop glue for large out-of-line-drop element layouts.

--build: compile harness/ with rustc 1.95.0 (save-temps) and extract the 21 drop_in_place::<Vec<E<N>>>
         bodies and relocations into bodies.bin / bodies.json.
--match: compare every unregistered complete .text FDE of the target family against the compiled body of
         the same element size; write windows.json. --register also writes the registry shard.
Static only: the captured node binary is read, never executed.
"""
import bisect, csv, hashlib, json, struct, subprocess, sys, os, re, glob
from pathlib import Path
sys.path.insert(0, "tools")
from byte_progress import compare, load_registry

HERE = Path("research/work-items/RE-001-node115-foundation-vec-drop-variants")
ELF = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CANON = "node115-w3-thinlto-rust-core-171b650"
SHARD = "research/byte-windows/foundation-vec-drop-variants.json"
PREFIX = "node115-vecdrop-variant-"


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
    tgt = Path("work/vecdrop-target").resolve()
    env = dict(os.environ, CARGO_TARGET_DIR=str(tgt), RUSTFLAGS="-C save-temps")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked"], cwd=HERE / "harness", env=env, check=True)
    objs = glob.glob(str(tgt / "release/deps/hl_vecdrop_bin-*.hl_vecdrop_bin.*-cgu.0.rcgu.o"))
    assert len(objs) == 1, objs
    fns = obj_functions(objs[0], r"drop_in_place.*Vec.*hl_vecdrop_bin..E")
    key = lambda nm: int(re.search(r"E\$LT\$(\d+)_usize", nm).group(1))
    blob, recs = b"", []
    for nm in sorted(fns, key=key):
        body, rels = fns[nm]
        recs.append({"symbol": nm, "element_size": 8 + 8 * key(nm), "offset": len(blob), "length": len(body),
                     "body_sha256": hashlib.sha256(body).hexdigest(), "relocations": rels})
        blob += body
    (HERE / "bodies.bin").write_bytes(blob)
    rustc = subprocess.run(["rustc", "+1.95.0", "-V"], capture_output=True, text=True).stdout.strip()
    meta = {"rustc": rustc, "profile": "release, opt-level 3, overflow-checks, ThinLTO, codegen-units 1, -C save-temps", "bodies": recs}
    (HERE / "bodies.json").write_text(json.dumps(meta, indent=1) + "\n")
    print("bodies", len(recs), "bytes", len(blob))


def match(register):
    B = Path(ELF).read_bytes(); assert hashlib.sha256(B).hexdigest() == SHA
    text_va, text_off = 0x1419300, 0x1418300
    def rd(va, n): return B[text_off + va - text_va:text_off + va - text_va + n]
    reg = json.loads(Path("research/byte-windows.json").read_text())
    node = [w for w in load_registry(".")["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX)]
    iv = sorted((w["start"], w["end"]) for w in node); ivs = [s for s, e in iv]
    def overlaps(s, e):
        i = bisect.bisect_left(ivs, e); return any(iv[j][1] > s for j in range(max(0, i - 64), i))
    canon = next(w for w in node if w["id"] == CANON)
    rows = csv.DictReader(open("work/index/node-115-fde.tsv"), delimiter="\t")
    fdes = [(int(r["start_va"], 16), int(r["end_va"], 16)) for r in rows if r["section"] == ".text"]
    fde_starts = {s for s, e in fdes}
    blob = (HERE / "bodies.bin").read_bytes()
    bodies = json.loads((HERE / "bodies.json").read_text())["bodies"]
    def dest(va, r):
        P = va + r["offset"]; v, = struct.unpack("<i", rd(P, 4)); return P + v - r["addend"]
    records, rejected = [], {}
    for b in bodies:
        src = blob[b["offset"]:b["offset"] + b["length"]]; n = b["length"]
        assert n == canon["end"] - canon["start"]
        cdest = {r["offset"]: dest(canon["start"], r) for r in b["relocations"]}
        for s, e in fdes:
            if e - s != n or overlaps(s, e): continue
            res = compare(src, rd(s, n), b["relocations"])
            if not res["relocation_qualified"]: continue
            dests, ok = [], True
            for r in b["relocations"]:
                d = dest(s, r)
                if "hl_vecdrop_bin..D" in r["symbol"]:
                    same = None; ok = ok and d in fde_starts
                else:
                    same = d == cdest[r["offset"]]; ok = ok and same
                dests.append({"offset": r["offset"], "symbol": r["symbol"], "va": hex(d),
                              "canonical_va": hex(cdest[r["offset"]]), "same_as_canonical": same})
            if not ok:
                rejected[hex(s)] = "relocation destination check"; continue
            comp = {k: res[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_bytes",
                                        "equal_non_relocation_bytes", "raw_equal", "relocation_qualified")}
            records.append({"id": PREFIX + "%x" % s, "start": s, "end": e, "element_size": b["element_size"],
                            "body": b["symbol"], "source_offset": b["offset"], "source_body_sha256": b["body_sha256"],
                            "target_body_sha256": hashlib.sha256(rd(s, n)).hexdigest(), "comparison": comp,
                            "relocations": [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in b["relocations"]],
                            "relocation_destinations": dests})
    records.sort(key=lambda r: r["start"])
    summary = {"windows": len(records), "bytes": sum(r["end"] - r["start"] for r in records),
               "raw_equal_bytes": sum(r["comparison"]["raw_equal_bytes"] for r in records),
               "element_sizes": len({r["element_size"] for r in records}), "rejected_on_destination": len(rejected)}
    out = {"schema_version": 1, "work_item": "RE-001", "target": ELF, "target_sha256": SHA, "canonical": CANON,
           "summary": summary, "records": records, "rejected": rejected, "captured_binary_executed": False}
    (HERE / "windows.json").write_text(json.dumps(out, indent=1) + "\n")
    if register:
        ev = str(HERE / "windows.json"); ws = []
        for i, r in enumerate(records):
            so, n = r["source_offset"], r["end"] - r["start"]
            label = ("core (rustc 1.95.0) drop_in_place::<Vec<T>> with out-of-line element drop glue, element size %#x, "
                     "align 8 [layout-equivalent representative E<%d>; element drop callee unverified]") % (r["element_size"], (r["element_size"] - 8) // 8)
            ws.append({"id": r["id"], "label": label, "component": "foundation", "dependency": "rust-core",
                       "target": "node115", "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                       "source": {"path": str(HERE / "bodies.bin"), "encoding": "binary", "offset": so, "length": n,
                                  "body_sha256": hashlib.sha256(blob[so:so + n]).hexdigest()},
                       "source_kind": "rustc 1.95.0 compiler object (layout-equivalent harness)",
                       "boundary_basis": "Complete .eh_frame .text FDE; full body compares relocation-qualified with the compiled body of the same element size",
                       "evidence": ev, "relocations": {"path": ev, "pointer": ["records", i, "relocations"]}})
        Path(SHARD).write_text(json.dumps({"schema_version": 1, "windows": ws}, separators=(",", ":"), ensure_ascii=False) + "\n")
        if SHARD not in reg["shards"]: reg["shards"].append(SHARD)
        reg["evidence_sha256"][ev] = hashlib.sha256((HERE / "windows.json").read_bytes()).hexdigest()
        reg["evidence_sha256"][str(HERE / "bodies.bin")] = hashlib.sha256(blob).hexdigest()
        Path("research/byte-windows.json").write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False) + "\n")
    print(json.dumps(summary, indent=1))


if "--build" in sys.argv: build()
if "--match" in sys.argv or "--register" in sys.argv: match("--register" in sys.argv)
