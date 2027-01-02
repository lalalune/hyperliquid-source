"""Issue #3909. Rebuild and place Chain and SpotMarkKind codecs without execution."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = ITEMS.parents[1]
BASE = ITEMS / "RE-015-i3909-cross-cgu-codec-placements"
CODEC = runpy.run_path(str(BASE / "rebuild.py"))
ELF = runpy.run_path(str(ITEMS / "RE-015-node115-constants-lazy-selectors/verify.py"))
CFI = runpy.run_path(str(ITEMS / "RE-015-node115-constants-json-default-order/verify.py"))
PAIR = runpy.run_path(str(ITEMS / "RE-001-node115-l1map-pairs/rebuild.py"))
REGISTRY = runpy.run_path(str(ROOT / "tools/byte_progress.py"))["load_registry"]
digest, require = ELF["digest"], ELF["require"]
VISITORS = {0x14BF120, 0x14C07C0, 0x14C12B0}


def build(tmp):
    probe = tmp / "probe"
    shutil.copytree(BASE / "harness", probe)
    for binary, flags in [("constants_cross_cgu_codecs", []), ("chain_ser", ["-Ccodegen-units=1"])]:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                        "--bin", binary, "--", "-Csave-temps", *flags],
                       check=True, cwd=probe, env=dict(os.environ, RUSTFLAGS="",
                                                      CARGO_TARGET_DIR=str(tmp / "target")))
    return tmp / "target/release/deps"


def descriptors(storage, names, base, read, links):
    require(len(names) in (3, 4) and len(storage) == 16*len(names), "descriptor count")
    require(read(base, len(storage)) == storage, "descriptor storage")
    targets = []
    for i, word in enumerate(names):
        ptr, length = struct.unpack_from("<QQ", storage, 16*i)
        slot = base + 16*i
        require(not ptr and length == len(word) and slot+8 not in links, "descriptor length")
        address = links[slot]
        require(read(address, length) == word, "variant spelling")
        targets.append(address)
    return targets


def check_tables(obj, sym, row, read, links, tables):
    fields = {p["offset"]: p for p in row["placed_fields"]}
    for off, kind, add, ref in obj.rels(sym[2]):
        field = fields[off]
        require((kind, add) == (field["kind"], field["addend"]), "object relocation")
        if not field["basis"].startswith("relro_"):
            continue
        base = field["destination"]
        storage = obj.section(ref[2])
        names = []
        for pos, k, shift, text in obj.rels(ref[2]):
            require((pos, k) == (16*len(names), 1), "name relocation")
            length, = struct.unpack_from("<Q", storage, pos+8)
            start = text[3]+shift
            names.append(obj.section(text[2])[start:start+length])
        require(names in (CODEC["CHAIN_NAMES"], CODEC["SPOT_MARK_NAMES"]), "name order")
        pointers = descriptors(storage, names, base, read, links)
        tables[hex(base)] = dict(pointers=pointers, names=[n.decode() for n in names],
                                 sha256=digest(storage))


def field_list(row):
    return [[f[key] for key in ("offset", "kind", "addend", "destination")]
            for f in row["placed_fields"]]


def compare(deps, tmp):
    # Freeze the original candidate set. The live catalogue has additional
    # constants consumers and many unrelated monomorphizations.
    old = json.loads((BASE / "linked-comparison.json").read_bytes(), object_pairs_hook=_strict_object_pairs_269_0204)
    anchors = json.loads((BASE / "predictions.json").read_bytes(), object_pairs_hook=_strict_object_pairs_269_0204)["anchors"]
    starts = {r["start"] for r in old["records"]}
    starts.update(int(v, 16) for vs in anchors["helper_families"].values() for v in vs)
    windows = REGISTRY(ROOT)["windows"]
    rows = [r for r in windows if r["target"] == "node115" and r["start"] in starts]
    require(len(rows) == len(starts) == 79, "input windows")
    registry = tmp / "selected.json"
    registry.write_text(json.dumps({"windows": rows}))
    image = CODEC["NodeImage"]()
    objs = CODEC["load_objects"](deps)[0]
    fresh, plan, blob, _ = CODEC["build_plan_and_link"](image, objs, registry)
    require(fresh["rustc_version"] == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    require(plan["anchors"] == anchors and fresh["summary"] == old["summary"], "plan drift")
    require(blob == (BASE / "linked-code.bin").read_bytes(), "linked code")
    frames, _, links = ELF["index"](image.raw)
    tables, records = {}, []

    def read(va, length):
        return PAIR["read_va"](image.raw, va, length)

    for row, prior in zip(fresh["records"], old["records"], strict=True):
        va = row["start"]
        require(row["id"] == prior["id"] and field_list(row) == field_list(prior), "placement")
        require(row["raw_compiled_sha256"] == prior["raw_compiled_sha256"], "compiler body")
        if va in VISITORS:
            continue
        obj = PAIR["NAME"]["Object"]((deps / row["object"]).read_bytes())
        sym, = [s for s in obj.syms if s[0] == row["symbol"] and s[1] == 2 and s[2]]
        require(not sym[3] and sym[4] == frames[va]["end"]-va == row["length"], "extent")
        check_tables(obj, sym, row, read, links, tables)
        profile = PAIR["profile"](image.raw, frames[va], obj, sym, links)
        unwind = CFI["linked_unwind"](va, profile)
        require(not unwind["extra_target_nops"], "FDE padding")
        records.append(dict(start=va, end=row["end"], before=row["raw_equal_before"],
                            fields=row["placed_count"], unwind=unwind))
    require(len(records) == 26 and len(tables) == 7, "coverage")
    return dict(sha256=digest(image.raw), tables=tables, records=records)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        result = compare(build(Path(d)), Path(d))
    data = (json.dumps(result, indent=2)+"\n").encode()
    path = HERE / "linked-unwind.json"
    if args.write:
        path.write_bytes(data)
    require(data == path.read_bytes(), "records drift")
    print("node #115", result["sha256"])
    print("linked-unwind.json", digest(data))
    rows = result["records"]
    print(len(rows), "FDEs", sum(r["before"] for r in rows), "->",
          sum(r["end"]-r["start"] for r in rows), "equal bytes",
          sum(r["fields"] for r in rows), "placements")
    print(len(result["tables"]), "name arrays", sum(r["unwind"]["lsda_bytes"] for r in rows),
          "LSDA bytes")


if __name__ == "__main__":
    main()
