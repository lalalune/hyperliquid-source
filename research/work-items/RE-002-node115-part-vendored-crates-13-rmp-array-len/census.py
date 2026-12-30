"""Compare three rmp / rmp-serde functions of node #115 with the bodies compiled from the harness of this packet.
Never executes anything.

census.py DEPS --write   extract from DEPS (target/release/deps of build.sh), write bodies.bin and census.json
census.py DEPS           same extraction, require equality with the committed files
census.py                check the committed files against the target only
census.py --register     also write the windows marked register into research/byte-windows/dep-vendored-crates-p13.json
"""
import hashlib, json, re, struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/byte-windows/dep-vendored-crates-p13.json"
FUNCS = [
    dict(start=0x159a520, size=447, token="MaybeUnknownLengthCompound", tail="SerializeSeq$GT$3end17", crate="rmp-serde", register=False,
         label="rmp-serde (1.3.0) <MaybeUnknownLengthCompound<W, C> as SerializeSeq>::end"),
    dict(start=0x159f130, size=718, token="_ZN3rmp6encode15write_array_len17", tail="", crate="rmp",
         register=True,
         label="rmp (0.8.14) encode::write_array_len instance, grow path of Vec::reserve inlined (writer type not established)"),
    dict(start=0x159f400, size=288, token="_ZN3rmp6encode15write_array_len17", tail="", crate="rmp",
         register=True,
         label="rmp (0.8.14) encode::write_array_len instance, Vec::reserve via do_reserve_and_handle (writer type not established)"),
]


def stable(name):
    """Symbol names without the per-build hashes (Rust disambiguators, LLVM and anonymous-label suffixes)."""
    name = re.sub(r"17h[0-9a-f]{16}E", "E", name)
    name = re.sub(r"\.llvm\.[0-9]+", "", name)
    return re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", name)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(data) == SHA, "target digest")
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as f:
        text = ELFFile(f).get_section_by_name(".text")
        delta = text["sh_offset"] - text["sh_addr"]
    return {f["start"]: data[f["start"] + delta:f["start"] + delta + f["size"]] for f in FUNCS}


def extract(deps):
    """Every compiled body with the name and size of each function; all copies of one must be the same body."""
    found = {f["start"]: set() for f in FUNCS}
    for path in sorted(Path(deps).glob("hl_node115_l1seq_bin-*.rcgu.o")):
        with path.open("rb") as fh:
            obj = ELFFile(fh)
            syms = obj.get_section_by_name(".symtab")
            for s in syms.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC":
                    continue
                for f in FUNCS:
                    if f["token"] not in s.name or f["tail"] not in s.name or s["st_size"] != f["size"]:
                        continue
                    sec = obj.get_section(s["st_shndx"])
                    require(s["st_value"] == 0 and sec.data_size == f["size"], "function extent")
                    rels = []
                    for r in obj.get_section_by_name(".rela" + sec.name).iter_relocations():
                        sym = syms.get_symbol(r["r_info_sym"])
                        name = sym.name or obj.get_section(sym["st_shndx"]).name
                        rels.append((r["r_offset"], r["r_info_type"], r["r_addend"], stable(name)))
                    found[f["start"]].add((sec.data(), stable(s.name), tuple(sorted(rels))))
    out = {}
    for f in FUNCS:
        require(len(found[f["start"]]) == 1, "one compiled body for %x" % f["start"])
        data, name, rels = next(iter(found[f["start"]]))
        out[f["start"]] = (data, name, [dict(offset=o, kind=k, addend=a, symbol=n) for o, k, a, n in rels])
    return out


def destinations(start, tb, rels):
    """Where each PC-relative field of the target copy points (observation only, not compared)."""
    out = []
    for r in rels:
        if r["kind"] in (2, 4, 9, 41, 42):
            v = struct.unpack_from("<i", tb, r["offset"])[0]
            out.append(hex(start + r["offset"] - r["addend"] + v))
    return out


def record(f, offset, body, name, rels, tb):
    res = compare(body, tb, rels)
    require(res["relocation_qualified"], "bytes outside relocation fields")
    return dict(start=f["start"], end=f["start"] + f["size"], source_offset=offset, source_body_sha256=sha(body),
                target_body_sha256=sha(tb), symbol=name, relocations=rels,
                target_destinations=destinations(f["start"], tb, rels), comparison=res)


def main(argv):
    tbs = target()
    deps = [a for a in argv if not a.startswith("--")]
    if deps:
        got = extract(deps[0])
        blob, recs = b"", []
        for f in FUNCS:
            body, name, rels = got[f["start"]]
            recs.append(record(f, len(blob), body, name, rels, tbs[f["start"]]))
            blob += body
        doc = dict(target_sha256=SHA, records=recs)
        out = {"bodies.bin": blob, "census.json": (json.dumps(doc, indent=1) + "\n").encode()}
        for name, raw in out.items():
            if "--write" in argv:
                (HERE / name).write_bytes(raw)
            require((HERE / name).read_bytes() == raw, name + " is not reproduced")
    doc = json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    blob = (HERE / "bodies.bin").read_bytes()
    require(doc["target_sha256"] == SHA and [r["start"] for r in doc["records"]] == [f["start"] for f in FUNCS],
            "committed records")
    for f, r in zip(FUNCS, doc["records"]):
        body = blob[r["source_offset"]:r["source_offset"] + f["size"]]
        require(sha(body) == r["source_body_sha256"], "committed body digest")
        require(record(f, r["source_offset"], body, r["symbol"], r["relocations"], tbs[f["start"]]) == r,
                "comparison is not reproduced")
        c = r["comparison"]
        print(hex(r["start"]) + ".." + hex(r["end"]), c["bytes"], "bytes, raw-equal", c["raw_equal_bytes"],
              "relocation fields", len(r["relocations"]), "relocation bytes", c["relocation_bytes"],
              "differing outside relocation fields", len(c["non_relocation_difference_offsets"]))
        pcrel = [x for x in r["relocations"] if x["kind"] in (2, 4, 9, 41, 42)]
        for x, dst in zip(pcrel, r["target_destinations"]):
            print("   ", x["offset"], x["kind"], dst, x["symbol"][:110])
    if "--register" in argv:
        rel = HERE.relative_to(ROOT).as_posix()
        new = []
        for i, (f, r) in enumerate(zip(FUNCS, doc["records"])):
            if not f["register"]:
                continue
            new.append(dict(id="node115-vc13-rmp-%x" % r["start"], label=f["label"] + " (0x%x)" % r["start"],
                            component="foundation", dependency="vendored-crates",
                            dependency_identity="vendored-crates:" + f["crate"],
                            target="node115", start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
                            source=dict(path=rel + "/bodies.bin", encoding="binary", offset=r["source_offset"],
                                        length=f["size"], body_sha256=r["source_body_sha256"]),
                            source_kind="published-crate rebuild",
                            boundary_basis="Complete node #115 .text FDE and compiled STT_FUNC of equal size",
                            evidence=rel + "/census.json",
                            relocations=dict(path=rel + "/census.json", pointer=["records", i, "relocations"])))
        ids = {w["id"] for w in new}
        shard = ROOT / SHARD
        rows = [w for w in json.loads(shard.read_text(encoding="utf-8"))["windows"] if w["id"] not in ids] + new
        rows.sort(key=lambda w: w["start"])
        shard.write_text(json.dumps(dict(schema_version=1, windows=rows), separators=(",", ":")) + "\n", encoding="utf-8")
        path = ROOT / "research/byte-windows.json"
        reg = json.loads(path.read_text(encoding="utf-8"))
        for name in ("bodies.bin", "census.json"):
            reg["evidence_sha256"][rel + "/" + name] = sha((HERE / name).read_bytes())
        path.write_text(json.dumps(reg, separators=(",", ":")) + "\n", encoding="utf-8")
        print("registered", len(new), "windows in", SHARD)


if __name__ == "__main__":
    main(sys.argv[1:])
