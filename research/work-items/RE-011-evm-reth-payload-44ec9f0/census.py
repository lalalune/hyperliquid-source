"""RE-011 #3918. Reth115 Legacy and EIP-1559 payload writers. MIT."""
import argparse
import csv
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PARENT = HERE.parent / "RE-011-evm-reth-inner-44eeea0"
inner = runpy.run_path(str(PARENT / "census.py"))
tx = inner["tx"]
check = tx.check
WINDOW_PREFIX = "node115-evm-reth-payload-"
TARGETS = [(0x44EC9F0, "legacy", "Legacy"), (0x44ED300, "dynamic", "EIP-1559")]
ROLES = dict(map="hdr_map", array="hdr_seq", key="str", quantity="u64",
             price="u128", chain="opt_chain", kind="tx_kind", destination="if_to_1559",
             access="if_access_list", value="kf_value", input="kf_bytes")


def rows(name):
    path = HERE.parent / "evm-tx-rmp-struct-serializers-115" / (name + ".tsv")
    with path.open() as f:
        return list(csv.DictReader(f, delimiter="\t"))


def measure(image, out, source):
    roles = {r["role"]: int(r["family_b"], 16) for r in rows("roles") if r["family_b"] != "-"}
    parent = json.loads((PARENT / "census.json").read_bytes())
    signed, = [r for r in parent["records"] if r["start"] == 0x44F18F0]
    result = dict(target_sha256=tx.v.TARGET_SHA, records=[])
    bindings = {}
    bodies = b""
    for start, name, label in TARGETS:
        elf, obj = compile_one(out, source, name)
        c = tx.compare(image, start, obj)
        fields = [r for r in rows("fields") if int(r["body"], 16) == start]
        keys = [r["name"] for r in fields if r["name"] != "-"]
        check(len(keys) == 7 and keys == [bytes.fromhex(b).decode() for _, b in c["data_literals"]],
              "literal order")
        calls, helpers = {}, {}
        for r in obj["relocations"]:
            check(r["width"] == 4 and r["addend"] == -4 and r["kind"] in (2, 4), "operand")
            symbol = r["object_symbol"]
            dest, = c["symbol_to_target"][symbol]
            check(bindings.setdefault(symbol, dest) == dest, "inconsistent shared operand")
            if r["kind"] == 2:
                check("data" in r, "missing key")
                continue
            fn, = [k for k in ROLES if f"wire{len(k)}{k}17h" in symbol]
            role = ROLES[fn]
            site = start + r["offset"] - 1
            check(dest == hex(roles[role]) and image.read(site, 1) == b"\xe8", "callee")
            calls[hex(site)] = role
            helpers[role] = image.extent(roles[role])
        check(list(calls.values())[:2] == ["hdr_map", "hdr_seq"], "map/array")
        check([(s, r) for s, r in calls.items() if r not in ("hdr_map", "hdr_seq", "str")] ==
              [(r["call_site"], r["role"]) for r in fields], "field callees")
        edge, = signed["calls"]["legacy" if name == "legacy" else "eip1559"]
        site = int(edge, 16)
        data = image.read(site, 5)
        check(data[0] == 0xe8 and site+5+struct.unpack_from("<i", data, 1)[0] == start, "signed caller")
        f = image.extent(start)
        body = bytes.fromhex(obj["hex"])
        result["records"].append(dict(
            start=start, end=f["end"], symbol=name, label=label, source_offset=len(bodies),
            length=len(body), source_body_sha256=tx.sha(body), comparison=c,
            relocations=obj["relocations"], unwind=tx.unwind(elf, name, image, f),
            signed_call=edge, callers=tx.v.callers(image, start), calls=calls, helpers=helpers))
        bodies += body
    check(len(set(bindings.values())) == len(bindings), "shared destination")
    return result, bodies


def compile_one(out, source, name):
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        return inner["compile_writer"](out, Path(tmp), source, name)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/census.json"
    source = path + "/bodies.bin"
    windows = []
    for i, r in enumerate(records):
        window = dict(id=WINDOW_PREFIX + format(r["start"], "x"), component="evm", target="node115",
                  label=f"Reth115 {r['label']} wire payload MessagePack writer ({hex(r['start'])})",
                  start=r["start"], end=r["end"], target_body_sha256=r["comparison"]["target"]["sha256"],
                  source=dict(path=source, encoding="binary", offset=r["source_offset"], length=r["length"],
                              body_sha256=r["source_body_sha256"]),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Full #115 FDE, direct caller xrefs, rustc 1.95.0 ThinLTO STT_FUNC, CFI and literals",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        windows.append(window)
    return dict(windows=windows, evidence_sha256={evidence: census_sha, source: bodies_sha})


def register():
    import register_census_delta
    register_census_delta.register(HERE)
    index = ROOT / "research/byte-windows.json"
    shard = ROOT / "research/byte-windows/fp-evm.json"
    doc, owner = [json.loads(p.read_bytes()) for p in (index, shard)]
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    check(len(rows) == 2, "registered pair")
    for row in rows:
        doc["windows"].remove(row)
        owner["windows"].append(row)
    for p, data in [(index, doc), (shard, owner)]:
        style = dict(indent=2) if p.read_bytes().startswith(b"{\n") else dict(separators=(",", ":"))
        p.write_text(json.dumps(data, **style) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = tx.v.Image(tx.v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", tx.v.TARGET_SHA)
    out = tx.build()
    manifest = HERE.parent / "RE-011-node115-bridge-identity-batch-13/Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-j5",
                    "--manifest-path", manifest, "--target-dir", out.parent / "rmp",
                    "-p", "rmp", "-p", "rmp-serde"], check=True)
    source = (HERE / "wire.rs").read_text(encoding="utf-8")
    result, body = measure(image, out, source)
    check(measure(image, out, source) == (result, body), "rebuild")
    for r in result["records"]:
        c = r["comparison"]
        print("Two builds", hex(r["start"]), hex(r["end"]), c["raw_equal_bytes"], "/", r["length"],
              "raw equal, masked", c["masked_bytes"], "unmasked differences", c["unmasked_unequal_offsets"])
        print("caller", r["callers"], "calls", r["calls"])
        print("literals", c["data_literals"])
        pos = r["source_offset"]
        tx.controls(image, r, body[pos:pos+r["length"]])
        _, wrong = compile_one(out, source.replace('"gas"', '"gaz"'), r["symbol"])
        diff = tx.q.compare(image, r["start"], wrong)
        check(not diff["unmasked_unequal_offsets"] and diff["data_literals_unequal"] == 1, "key control")
        print("reject gaz despite equal nonrelocation text")
    typed = source.replace("chain_id: [u64; 2]", "chain_id: Option<u64>").replace(
        "c_impl,(v:&[u64;2]", "c_impl,(v:&Option<u64>").replace(
        "t.chain_id[0] == 0", "t.chain_id.is_none()").replace("t.chain_id[0] != 0", "t.chain_id.is_some()")
    _, wrong = compile_one(out, typed, "legacy")
    size = len(bytes.fromhex(wrong["hex"]))
    check(size != 604, "typed chain tag")
    print("reject Option<u64> legacy extent", size, "vs 604")
    _, wrong = compile_one(out, source.replace("begin(w, 9)", "begin(w, 8)"), "dynamic")
    offsets = tx.q.compare(image, 0x44ED300, wrong)["unmasked_unequal_offsets"]
    check(len(offsets) == 2, "field count")
    print("reject count 8 in place of 9 at offsets", offsets)
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name + " drift")
        print(name, tx.sha(data))
    if args.register:
        register()
