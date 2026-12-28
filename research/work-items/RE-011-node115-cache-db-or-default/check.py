"""RE-011 #11390. Entry<Address, DbAccount>::or_default (0x29aef60) and the OnceLock<Bytecode> init closure (0x22f3160). MIT.

Reuses the checker of RE-011-i3922-cache-db-commit-basic: the same build (build.sh variant b, here with the std source remap of ./build.sh) and the
same frame, relocation, data-corruption and drift controls; only the wanted function differs.
"""
import argparse
import collections
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-011-i3922-cache-db-commit-basic"
spec = importlib.util.spec_from_file_location("cache_db_check", BASE / "check.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

WANT = {
    0x29aef60: ("b", ("5Entry", "9DbAccount", "10or_default"),
                "std HashMap Entry<alloy_primitives::Address, revm_database::DbAccount>::or_default, "
                "instantiated by revm-database 41.0.0 CacheDB<&EvmDb>::commit (0x2950340)", "evm-rpc"),
    0x22f3160: ("b", ("15call_once_force", "8Bytecode", "11default_ref"),
                "std Once::call_once_force closure of OnceLock<revm_bytecode::Bytecode>::initialize from "
                "revm-bytecode 41.0.0 Bytecode::default_ref", "foundation"),
}
base.WANT = {a: w[:3] for a, w in WANT.items()}
BIN, DOC = HERE / "bodies.bin", HERE / "records.json"
SHARD = "research/byte-windows/dep-rust-std-cache-db-or-default.json"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def register(rows):
    reg_path = Path("research/byte-windows.json")
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    windows = []
    for i, row in enumerate(rows):
        a = row["start"]
        ident, prior_id = f"node115-cache-db-or-default-{a:x}", f"node115-i3929-hse2-{a:x}"
        others = [w for w in base.registry.load()["windows"] if w["target"] == "node115"
                  and w["id"] not in (ident, prior_id) and w["start"] < row["end"] and a < w["end"]]
        base.require(not others, "overlap " + " ".join(w["id"] for w in others))
        window = dict(
            id=ident, component=WANT[a][3], dependency="rust-std", target="node115",
            start=a, end=row["end"], label=f"{WANT[a][2]} ({a:#x})", target_body_sha256=row["target_body_sha256"],
            source=dict(path=source, encoding="binary", offset=row["source_offset"], length=row["bytes"],
                        body_sha256=row["source_body_sha256"]),
            source_kind="Published revm-database 41.0.0 code over a declared account store, unplaced ThinLTO object",
            boundary_basis="Whole #115 FDE and LSDA rows in RE-011-i3922-cache-db-commit-basic/check.py measure()",
            evidence=proof, relocations=dict(path=proof, pointer=["records", i, "relocations"]))
        prior = [w for w in reg["windows"] if w["id"] == prior_id]
        if not prior and Path(SHARD).exists():
            prior = [w["prior_candidate"] for w in json.loads(Path(SHARD).read_text(encoding="utf-8"))["windows"]
                     if w["id"] == ident and w.get("prior_candidate")]
        if prior:
            window["prior_candidate"] = prior[0]
        reg["windows"] = [w for w in reg["windows"] if w["id"] != prior_id]
        windows.append(window)
    if SHARD not in reg["shards"]:
        reg["shards"].append(SHARD)
    if not Path(SHARD).exists():
        Path(SHARD).write_text(json.dumps(dict(schema_version=1, windows=[]), indent=1) + "\n", encoding="utf-8")
    reg_path.write_text(json.dumps(reg, separators=(",", ":")) + "\n", encoding="utf-8")
    base.registry.upsert_windows(windows, shard=SHARD,
                                 evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("b1", type=Path)
    parser.add_argument("b2", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    base.require(args.b1.resolve() != args.b2.resolve(), "distinct builds")
    image, target, elf = base.readers.Image(), base.unwind.load_target(), base.macro.Target()
    got = [sorted(base.compare(b, "b", image, target, elf), key=lambda r: r[0]["start"]) for b in (args.b1, args.b2)]
    base.require(got[0] == got[1], "build drift")
    blob, rows = b"", []
    for row, body in got[0]:
        row["source_offset"] = len(blob)
        blob += body
        rows.append(row)
    data = (json.dumps(dict(target_sha256=base.readers.SHA, records=rows), indent=1, sort_keys=True) + "\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(blob)
    base.require(DOC.read_bytes() == data and BIN.read_bytes() == blob, "packet drift")
    print("RE-011 #11390 node #115", base.readers.SHA)
    for row in rows:
        c = collections.Counter(r["result"] for r in row["relocations"])
        print(hex(row["start"]), hex(row["end"]), row["bytes"], "raw equal", row["raw_equal_bytes"],
              "outside fields", row["equal_non_relocation_bytes"], "fields", len(row["relocations"]),
              dict(sorted(c.items())), "LSDA rows", len(row["sites"] or []), "data objects", row["checked_data_objects"],
              "thread-local", row["thread_local"], "extra CFA nops", row["trailing_cfa_nops"])
        print(" ", row["symbol"])
        for t, r in sorted({(r["target"] or 0, r["symbol"]) for r in row["relocations"] if r["result"] == "differs"}):
            print("  differs", hex(t), r)
    print("two builds equal; code, data, frame and omitted-field controls rejected")
    if args.register:
        register(rows)
