"""RE-011 #3922. Verify the BlockOverrides reader and three quantity readers. MIT."""
import argparse
import collections
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
MACRO = HERE.parent / "RE-011-i3922-evm-rpc-server-macro"
sys.path.insert(0, str(MACRO))
import extract
from link import load
spec = importlib.util.spec_from_file_location("macro_check", MACRO / "verify.py")
macro = importlib.util.module_from_spec(spec)
spec.loader.exec_module(macro)
sys.path.insert(0, str(HERE.parent / "RE-011-i3922-using-big-blocks"))
from verify import digest, readers, require, unwind
from key import measure
import byte_progress
import vaults_registry_i3925 as registry

# start: (variant, symbol parts, label)
WANT = {
    0x1e5e8e0: ("a", ("18deserialize_struct", "14BlockOverrides"),
                "BlockOverrides field reader of the eth_call parameters"),
    0x29a0530: ("a", ("14BlockOverrides", "17___DeserializeWith", "9visit_map"),
                "optional u64 quantity field reader"),
    0x29aec70: ("a", ("18TransactionRequest", "17___DeserializeWith", "9visit_map"),
                "optional u8 quantity field reader of TransactionRequest"),
    0x29fee40: ("b", ("5ruint7support5serde", "UintKj8_Kj1_", "11deserializeQ", "7StrRead"),
                "ruint Uint<8, 1> reader"),
}
BIN, DOC = HERE / "readers.bin", HERE / "records.json"


def compare(folder, variant, image, target, elf):
    require((folder / "Cargo.lock").read_bytes() == (HERE / "Cargo.lock").read_bytes(), "lock")
    require((folder / "src/company.rs").read_bytes() == (HERE / f"ballast/{variant}.rs").read_bytes(), "variant")
    deps = folder / "target/release/deps"
    objects = [unwind.Object(p.read_bytes()) for p in sorted(deps.glob(
        "evm_rpc_api-*evm_rpc_api*.rcgu.o.rcgu.o")) if "no-opt" not in p.name]
    funcs = [(obj, *f) for obj in objects for f in obj.functions()]
    starts = [a for a in WANT if WANT[a][0] == variant]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        extract.main(str(deps / "evm_rpc_api-*.rcgu.o"), tmp, starts)
        nodes, blob = load(tmp)
    linked = {r["start"]: r for r in macro.rows(elf, nodes, blob, starts)}
    out = []
    for a in starts:
        size = image.fdes[a] - a
        roots = [f for f in funcs if f[-1] == size and any(all(p in s for p in WANT[a][1]) for s in f[1])]
        roots.sort(key=lambda f: f[1][0])
        require(roots, f"{a:#x} no compiled reader")
        row, body, code = measure(roots[0], a, image, target)
        require(len({f[0].body(*f[2:])[0] for f in roots}) == 1, "instances differ")
        edges = linked.get(a)
        require(edges and edges["source_body_sha256"] == digest(body), f"{a:#x} graph identity")
        for field, edge in zip(row["relocations"], edges["relocations"], strict=True):
            require(all(field[k] == edge[k] for k in field), "ELF relocation drift")
            require(edge["result"] != "wrong", "wrong reference")
            field.update(edge)
        require(row["relocations"] and not byte_progress.compare(
            body, code, row["relocations"][1:])["relocation_qualified"], "omitted relocation")
        # Changing the code, or a data object that the code refers to, must lose the function.
        node = next(n for n in nodes if n["code"] and n["sha256"] == digest(body))
        data = sorted({r[4] for r in node["relocations"]
                       if r[4] is not None and r[4] >= 0 and not nodes[r[4]]["code"] and nodes[r[4]]["size"]})
        for at in [node["offset"]] + [nodes[n]["offset"] for n in data]:
            if at in {nodes[n]["offset"] + r[0] for n in data for r in nodes[n]["relocations"]}:
                continue
            bad = bytearray(blob)
            bad[at] ^= 1
            require(a not in {r["start"] for r in macro.rows(elf, nodes, bytes(bad), [a])}, f"corruption {at}")
        row["checked_data_objects"] = len(data)
        out.append((row, body))
    return out


def register(rows):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    windows = []
    for i, row in enumerate(rows):
        a = row["start"]
        if a == 0x29a0530:  # registered by RE-002-node115-harness-rematch-06 first; kept here as a replay
            continue
        ident = f"node115-fp-i3922-block-overrides-{a:x}"
        for w in registry.load()["windows"]:
            if w["target"] == "node115" and w["start"] < row["end"] and a < w["end"]:
                require(w["id"] == ident, f"overlap {w['id']}")
        windows.append(dict(
            id=ident, component="evm-rpc", dependency="vendored-crates", target="node115", start=a, end=row["end"],
            label=f"{WANT[a][2]} ({a:#x})", target_body_sha256=row["target_body_sha256"],
            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                        body_sha256=row["source_body_sha256"]),
            source_kind="Rust reader of alloy-rpc-types-eth types, unplaced ThinLTO object",
            boundary_basis="Whole #115 FDE and LSDA rows in check.py",
            evidence=proof, relocations=dict(path=proof, pointer=["records", i, "relocations"])))
    registry.upsert_windows(windows, shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for n in ("a1", "b1", "a2", "b2"):
        parser.add_argument(n, type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    require(len({p.resolve() for p in (args.a1, args.b1, args.a2, args.b2)}) == 4, "distinct builds")
    image, target, elf = readers.Image(), unwind.load_target(), macro.Target()
    got = [sorted(compare(a, "a", image, target, elf) + compare(b, "b", image, target, elf),
                  key=lambda r: r[0]["start"]) for a, b in ((args.a1, args.b1), (args.a2, args.b2))]
    require(got[0] == got[1], "build drift")
    blob, rows = b"", []
    for row, body in got[0]:
        row["source_offset"] = len(blob)
        blob += body
        rows.append(row)
    data = (json.dumps(dict(target_sha256=readers.SHA, records=rows), indent=1, sort_keys=True) + "\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(blob)
    require(DOC.read_bytes() == data and BIN.read_bytes() == blob, "packet drift")
    print("RE-011 #3922 node #115", readers.SHA)
    for row in rows:
        c = collections.Counter(r["result"] for r in row["relocations"])
        print(hex(row["start"]), hex(row["end"]), row["bytes"], "raw equal", row["raw_equal_bytes"],
              "outside fields", row["equal_non_relocation_bytes"], "fields", len(row["relocations"]),
              dict(sorted(c.items())), "LSDA rows", len(row["sites"] or []), "data objects", row["checked_data_objects"])
        print(" ", row["symbol"])
        for t, r in sorted({(r["target"] or 0, r["symbol"]) for r in row["relocations"] if r["result"] == "differs"}):
            print("  differs", hex(t), r)
    print("two builds of each variant equal; code, data, frame and omitted-field controls rejected")
    if args.register:
        register(rows)
