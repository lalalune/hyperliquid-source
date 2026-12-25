"""RE-011 #3922. Verify the simulated call's transaction environment 0x2a04660. MIT."""
import argparse
import collections
import importlib.util
import json
from pathlib import Path
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("cache_db", HERE.parent / "RE-011-i3922-cache-db-commit-basic/check.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require, digest = base.require, base.digest

START, SYMBOL = 0x2A04660, "evm_rpc_api::tx_env"
LABEL = "Transaction environment of a simulated call: missing nonce from CacheDB, then alloy-evm 0.37.1 TryIntoTxEnv"
BIN, DOC = HERE / "bodies.bin", HERE / "records.json"


def compare(folder, image, target, elf):
    for p in ("Cargo.lock", "Cargo.toml", "src/lib.rs", "src/main.rs", "errors/src/lib.rs", "evmdb/src/lib.rs"):
        require((folder / p).read_bytes() == (HERE / p).read_bytes(), f"input {p}")
    deps = folder / "target/release/deps"
    objects = [base.unwind.Object(p.read_bytes()) for p in sorted(deps.glob(
        "evm_rpc_api-*evm_rpc_api*.rcgu.o.rcgu.o")) if "no-opt" not in p.name]
    roots = [(o, *f) for o in objects for f in o.functions() if any(base.name(s) == SYMBOL for s in f[0])]
    require(len(roots) == 1, f"{len(roots)} compiled functions")
    row, body, code = base.measure(roots[0], START, image, target)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        base.extract.main(str(deps / "evm_rpc_api-*.rcgu.o"), tmp, [START])
        nodes, blob = base.load(tmp)
    edges, = [r for r in base.macro.rows(elf, nodes, blob, [START]) if r["start"] == START]
    require(edges["source_body_sha256"] == digest(body), "graph identity")
    for field, edge in zip(row["relocations"], edges["relocations"], strict=True):
        require(all(field[k] == edge[k] for k in field), "ELF relocation drift")
        require(edge["result"] != "wrong", "wrong reference")
        field.update(edge)
    require(not base.byte_progress.compare(body, code, row["relocations"][1:])["relocation_qualified"], "omitted relocation")
    # Changing the code, or a constant that it refers to, must lose the function.
    node = next(n for n in nodes if n["code"] and n["sha256"] == digest(body))
    data = sorted({r[4] for r in node["relocations"] if r[4] is not None and r[4] >= 0
                   and not nodes[r[4]]["code"] and nodes[r[4]]["size"]})
    checked = 0
    for n in [None, *data]:
        at = node["offset"] if n is None else nodes[n]["offset"]
        if n is not None and any(r[0] == 0 for r in nodes[n]["relocations"]):
            continue
        bad = bytearray(blob)
        bad[at] ^= 1
        require(START not in {r["start"] for r in base.macro.rows(elf, nodes, bytes(bad), [START])}, f"corruption {at}")
        checked += n is not None
    row["checked_data_objects"] = checked
    return row, body


def register(row):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    ident = f"node115-fp-i3922-call-tx-env-{START:x}"
    for w in base.registry.load()["windows"]:
        if w["target"] == "node115" and w["start"] < row["end"] and START < w["end"]:
            require(w["id"] == ident, f"overlap {w['id']}")
    base.registry.upsert_windows([dict(
        id=ident, component="evm-rpc", dependency="vendored-crates", target="node115", start=START, end=row["end"],
        label=f"{LABEL} ({START:#x})", target_body_sha256=row["target_body_sha256"],
        source=dict(path=source, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
        source_kind="Published alloy-evm conversion behind an authored caller, unplaced ThinLTO object",
        boundary_basis="Whole #115 FDE and LSDA rows in check.py",
        evidence=proof, relocations=dict(path=proof, pointer=["records", 0, "relocations"]))],
        shard="research/byte-windows/fp-evm-rpc.json",
        evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for n in ("a", "b"):
        parser.add_argument(n, type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    require(args.a.resolve() != args.b.resolve(), "distinct builds")
    image, target, elf = base.readers.Image(), base.unwind.load_target(), base.macro.Target()
    (row, body), other = [compare(p, image, target, elf) for p in (args.a, args.b)]
    require((row, body) == other, "build drift")
    data = (json.dumps(dict(target_sha256=base.readers.SHA, records=[row]), indent=1, sort_keys=True) + "\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    print("RE-011 #3922 node #115", base.readers.SHA)
    c = collections.Counter(r["result"] for r in row["relocations"])
    print(hex(row["start"]), hex(row["end"]), row["bytes"], "raw equal", row["raw_equal_bytes"], "outside fields",
          row["equal_non_relocation_bytes"], "fields", len(row["relocations"]), dict(sorted(c.items())),
          "LSDA rows", len(row["sites"] or []), "data objects", row["checked_data_objects"],
          "extra CFA nops", row["trailing_cfa_nops"])
    for kind in ("differs", "open"):
        for t, r in sorted({(r["target"] or 0, r["symbol"]) for r in row["relocations"] if r["result"] == kind}):
            print(" ", kind, hex(t), base.name(r) if r.startswith("_R") else r)
    print("two builds equal; code, constant, frame and omitted-field controls rejected")
    if args.register:
        register(row)
