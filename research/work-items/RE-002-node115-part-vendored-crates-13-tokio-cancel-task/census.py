"""Compare tokio::runtime::task::harness::cancel_task 0x2b31de0 (547 B) with its compiled body. Never executes anything.

census.py DEPS --write   extract from DEPS (target/release/deps of build.sh), write bodies.bin and census.json
census.py DEPS           same extraction, require equality with the committed files
census.py                check the committed files against the target only
census.py --register     also write the window into research/byte-windows/dep-vendored-crates-p13.json
"""
import hashlib, json, re, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, N = 0x2b31de0, 547
WID = "node115-vc13-cancel-task-2b31de0"
SHARD = "research/byte-windows/dep-vendored-crates-p13.json"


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
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        off = text["sh_offset"] + START - text["sh_addr"]
        syms = [s for s in elf.get_section_by_name(".symtab").iter_symbols()] if elf.get_section_by_name(".symtab") else []
    return data[off:off + N]


def extract(deps):
    found = []
    for path in sorted(Path(deps).glob("block_join-*.block_join.*.rcgu.o")):
        with path.open("rb") as f:
            obj = ELFFile(f)
            syms = obj.get_section_by_name(".symtab")
            for s in syms.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or "harness11cancel_task17" not in s.name or s["st_size"] != N:
                    continue
                sec = obj.get_section(s["st_shndx"])
                require(s["st_value"] == 0 and sec.data_size == N, "function extent")
                rels = []
                for r in obj.get_section_by_name(".rela" + sec.name).iter_relocations():
                    sym = syms.get_symbol(r["r_info_sym"])
                    name = sym.name or obj.get_section(sym["st_shndx"]).name
                    rels.append(dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"], symbol=stable(name)))
                found.append((sec.data(), sorted(rels, key=lambda x: x["offset"])))
    require(len(found) == 1, "one 547-byte cancel_task in the build")
    return found[0]


def record(body, rels, tb):
    for r in rels:
        if r["kind"] == 22:
            r["relaxation"] = "gottpoff-ie-le"
            r["displacement"] = int.from_bytes(tb[r["offset"]:r["offset"] + 4], "little", signed=True)
    res = compare(body, tb, rels)
    require(res["relocation_qualified"], "bytes outside relocation fields")
    return dict(start=START, end=START + N, source_offset=0, source_body_sha256=sha(body), target_body_sha256=sha(tb),
                symbol="tokio::runtime::task::harness::cancel_task", relocations=rels, comparison=res)


def main(argv):
    tb = target()
    deps = [a for a in argv if not a.startswith("--")]
    if deps:
        body, rels = extract(deps[0])
        doc = dict(target_sha256=SHA, records=[record(body, rels, tb)])
        out = {"bodies.bin": body, "census.json": (json.dumps(doc, indent=1) + "\n").encode()}
        for name, raw in out.items():
            if "--write" in argv:
                (HERE / name).write_bytes(raw)
            require((HERE / name).read_bytes() == raw, name + " is not reproduced")
    doc = json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    body = (HERE / "bodies.bin").read_bytes()
    r, = doc["records"]
    require(doc["target_sha256"] == SHA and sha(body) == r["source_body_sha256"], "committed digests")
    require(record(body, [dict((k, v) for k, v in x.items() if k not in ("relaxation", "displacement")) for x in r["relocations"]], tb) == r,
            "comparison is not reproduced")
    c = r["comparison"]
    print("0x2b31de0..0x2b32003", c["bytes"], "bytes, raw-equal", c["raw_equal_bytes"], "relocation fields", len(r["relocations"]),
          "relocation bytes", c["relocation_bytes"], "differing outside relocation fields", len(c["non_relocation_difference_offsets"]))
    print("raw differences at", c["raw_difference_offsets"][:12], "...")
    if "--register" in argv:
        rel = HERE.relative_to(ROOT).as_posix()
        window = dict(id=WID, label="tokio (1.52.3 build) runtime::task::harness::cancel_task for the archive block point task (0x2b31de0)",
                      component="foundation", dependency="vendored-crates", dependency_identity="vendored-crates:tokio",
                      target="node115", start=START, end=START + N, target_body_sha256=r["target_body_sha256"],
                      source=dict(path=rel + "/bodies.bin", encoding="binary", offset=0, length=N, body_sha256=r["source_body_sha256"]),
                      source_kind="published-crate rebuild",
                      boundary_basis="Complete node #115 .text FDE and compiled STT_FUNC of equal size",
                      evidence=rel + "/census.json", relocations=dict(path=rel + "/census.json", pointer=["records", 0, "relocations"]))
        shard = ROOT / SHARD
        rows = [w for w in json.loads(shard.read_text(encoding="utf-8"))["windows"] if w["id"] != WID] + [window]
        rows.sort(key=lambda w: w["start"])
        shard.write_text(json.dumps(dict(schema_version=1, windows=rows), separators=(",", ":")) + "\n", encoding="utf-8")
        path = ROOT / "research/byte-windows.json"
        reg = json.loads(path.read_text(encoding="utf-8"))
        for name in ("bodies.bin", "census.json"):
            reg["evidence_sha256"][rel + "/" + name] = sha((HERE / name).read_bytes())
        path.write_text(json.dumps(reg, separators=(",", ":")) + "\n", encoding="utf-8")
        print("registered", WID, "in", SHARD)


if __name__ == "__main__":
    main(sys.argv[1:])
