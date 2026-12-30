"""Compare three h2 0.3.26 DynStreams::send_reset copies in node #115 with one compiled body. Never executes anything.

census.py DEPS --write   extract from DEPS (target/release/deps of build.sh), write bodies.bin and census.json
census.py DEPS           same extraction, require equality with the committed files
census.py                check the committed files against the target only
census.py --register     also write the windows into research/byte-windows/dep-vendored-crates-p13.json
"""
import hashlib, json, re, struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
N = 1463
STARTS = (0x170c820, 0x24939b0, 0x2493f70)
SHARD = "research/byte-windows/dep-vendored-crates-p13.json"
SYMBOL = "h2::proto::streams::streams::DynStreams<B>::send_reset"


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
    return {s: data[s + delta:s + delta + N] for s in STARTS}


def extract(deps):
    found = []
    for path in sorted(Path(deps).glob("hl_ax_probe-*.hl_ax_probe.*.rcgu.o")):
        with path.open("rb") as f:
            obj = ELFFile(f)
            syms = obj.get_section_by_name(".symtab")
            for s in syms.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or "DynStreams" not in s.name or "10send_reset17" not in s.name:
                    continue
                sec = obj.get_section(s["st_shndx"])
                require(s["st_value"] == 0 and sec.data_size == N and s["st_size"] == N, "function extent")
                rels = []
                for r in obj.get_section_by_name(".rela" + sec.name).iter_relocations():
                    sym = syms.get_symbol(r["r_info_sym"])
                    name = sym.name or obj.get_section(sym["st_shndx"]).name
                    rels.append(dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"], symbol=stable(name)))
                found.append((sec.data(), sorted(rels, key=lambda x: x["offset"])))
    require(len(found) == 1, "one 1463-byte DynStreams::send_reset in the build")
    return found[0]


def destinations(start, tb, rels):
    """Where each PC-relative field of the target copy points (observation only, not compared)."""
    out = []
    for r in rels:
        if r["kind"] in (2, 4, 9, 41, 42):
            v = struct.unpack_from("<i", tb, r["offset"])[0]
            out.append(hex(start + r["offset"] - r["addend"] + v))
    return out


def record(start, body, rels, tb):
    res = compare(body, tb, rels)
    require(res["relocation_qualified"], "bytes outside relocation fields")
    return dict(start=start, end=start + N, source_offset=0, source_body_sha256=sha(body), target_body_sha256=sha(tb),
                symbol=SYMBOL, relocations=rels, target_destinations=destinations(start, tb, rels), comparison=res)


def main(argv):
    tbs = target()
    deps = [a for a in argv if not a.startswith("--")]
    if deps:
        body, rels = extract(deps[0])
        doc = dict(target_sha256=SHA, records=[record(s, body, rels, tbs[s]) for s in STARTS])
        out = {"bodies.bin": body, "census.json": (json.dumps(doc, indent=1) + "\n").encode()}
        for name, raw in out.items():
            if "--write" in argv:
                (HERE / name).write_bytes(raw)
            require((HERE / name).read_bytes() == raw, name + " is not reproduced")
    doc = json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    body = (HERE / "bodies.bin").read_bytes()
    require(doc["target_sha256"] == SHA and [r["start"] for r in doc["records"]] == list(STARTS), "committed records")
    for r in doc["records"]:
        require(sha(body) == r["source_body_sha256"], "committed body digest")
        require(record(r["start"], body, r["relocations"], tbs[r["start"]]) == r, "comparison is not reproduced")
        c = r["comparison"]
        print(hex(r["start"]) + ".." + hex(r["end"]), c["bytes"], "bytes, raw-equal", c["raw_equal_bytes"],
              "relocation fields", len(r["relocations"]), "relocation bytes", c["relocation_bytes"],
              "differing outside relocation fields", len(c["non_relocation_difference_offsets"]))
    calls = [sorted(set(r["target_destinations"])) for r in doc["records"]]
    print("distinct relocation destinations per copy:", [len(c) for c in calls], "shared by all three:", len(set(calls[0]) & set(calls[1]) & set(calls[2])))
    if "--register" in argv:
        rel = HERE.relative_to(ROOT).as_posix()
        new = []
        for i, r in enumerate(doc["records"]):
            wid = "node115-vc13-h2-send-reset-%x" % r["start"]
            new.append(dict(id=wid, label="h2 (0.3.26) DynStreams<B>::send_reset (0x%x); one compiled body for three copies whose callees differ per B" % r["start"],
                            component="foundation", dependency="vendored-crates", dependency_identity="vendored-crates:h2",
                            target="node115", start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
                            source=dict(path=rel + "/bodies.bin", encoding="binary", offset=0, length=N, body_sha256=r["source_body_sha256"]),
                            source_kind="published-crate rebuild",
                            boundary_basis="Complete node #115 .text FDE and compiled STT_FUNC of equal size",
                            evidence=rel + "/census.json", relocations=dict(path=rel + "/census.json", pointer=["records", i, "relocations"])))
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
