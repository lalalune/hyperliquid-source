"""RE-011 #3922. Compare argument readers, including direct call chains and constants."""
import argparse
import json
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-002-node115-elf-json-struct-readers"))
import replay as readers
from replay import require, digest

# method, request poll, from_trait wrapper, field decoder, accepted names
ROUTES = {
    0x1E64540: ("eth_getBlockReceipts", 0x2D0D290, 0x1D74EE0, 0x26E32C0, [b"block_id", b"blockId"]),
    0x1E94260: ("eth_getSystemTxsByBlockNumber", 0x2D05000, 0x1D735D0, 0x26E9E00, [b"number"]),
    0x1F92200: ("eth_getBlockTransactionCountByNumber", 0x2D0A2E0, 0x1D73B60, 0x26E9E00, [b"number"]),
}
RECORDS = HERE / "records.json"
BODIES = HERE / "bodies.bin"


def extract(directory):
    rows = list(readers.Objects(directory / "objects").functions())
    selected = [m for m in rows if readers.stated(m["role"]) in ROUTES]
    names = set().union(*(readers.names_of(m) for m in selected))
    selected += [m for m in rows if m["role"] in names]
    require(not any("unread" in f for m in selected for f in m["fields"]), "unread constant")
    misses = {hex(a): [len(m["body"])//2, digest(bytes.fromhex(m["body"]))]
              for m in rows if (a := readers.stated(m["role"])) and a not in ROUTES}
    return sorted(selected, key=lambda m: json.dumps(m, sort_keys=True)), misses


def direct(image, start, dest, count):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    code = image.read(start, image.fdes[start] - start, ".text")
    sites = [i.address for i in cs.disasm(code, start) if i.mnemonic == "call"
             and i.operands[0].type == X86_OP_IMM and i.operands[0].imm == dest]
    require(len(sites) == count, f"{start:#x} -> {dest:#x}: {sites}")
    return sites


def compare(models, misses):
    image = readers.Image()
    proof = readers.replay([dict(m, kind="first") for m in models])
    require({r["start"] for r in proof["records"]} == set(ROUTES), "reader set")
    for a, row in misses.items():
        require(row[0] != image.fdes[int(a, 16)] - int(a, 16), "revisit length")
    proof["excluded_size_mismatches"] = misses
    for r in proof["records"]:
        a, m = r["start"], models[r["model"]]
        name, poll, wrapper, field, keys = ROUTES[a]
        code = image.read(a, r["end"] - a, ".text")
        body = bytes.fromhex(m["body"])
        require(r["title"] == "struct ParamsObject", "name")
        r.update(method=name, poll=poll, wrapper=wrapper, field=field,
                 poll_calls=direct(image, poll, wrapper, 1),
                 wrapper_calls=direct(image, wrapper, a, 1),
                 field_calls=direct(image, a, field, 2),
                 differences=[i for i, (x,y) in enumerate(zip(body, code)) if x != y])
        require(all(f["kind"] in (2, 4, 9) for f in m["fields"]), "mask")
        # An arbitrary different callee can still have a valid FDE. Bind the role as well.
        edges = readers.match(m, code, a, image)
        bindings = [dest for role, dest in edges if "DeserializeSeed" in role and str(field) in role]
        require(bindings == [field, field], str(bindings))
        key = next(f for f in m["fields"] if f.get("bytes") == keys[0].hex())
        shifted = bytearray(code)
        shifted[key["offset"]] ^= 1
        require(readers.match(m, shifted, a, image) is None, "changed key address")
        require(not readers.maps.same(m, code[:-1]), "short body")
        require(not readers.maps.same(m, bytes([code[0]^1])+code[1:]), "opcode")
        require(not readers.maps.same(dict(m, fields=m["fields"][1:]), code), "missing relocation")
        print(name, hex(a), hex(r["end"]), len(code), r["raw_equal"], len(m["fields"]),
              r["outside"], "controls 4/4", [hex(v) for v in r["field_calls"]])
    return proof


def register(proof):
    sys.path.insert(0, str(ROOT / "tools"))
    import vaults_registry_i3925 as registry
    path = str(RECORDS.relative_to(ROOT))
    binary = str(BODIES.relative_to(ROOT))
    windows = []
    for r in proof["records"]:
        start, i = r["start"], r["model"]
        body = bytes.fromhex(proof["models"][i]["body"])
        pos = len(readers.image_of(proof["models"][:i]))
        windows.append(dict(id=f"node115-fp-i3922-named-{start:x}",
            component="evm-rpc", target="node115", start=start, end=r["end"],
            label=f"evm-rpc ParamsObject JSON reader of {r['method']} ({start:#x})",
            target_body_sha256=r["sha256"], evidence=path,
            source_kind="Independent Rust 1.95.0 layout model",
            boundary_basis="Complete #115 FDE, request and wrapper calls, STT_FUNC, visitor name and field reader edges",
            source=dict(path=binary, encoding="binary", offset=pos, length=len(body), body_sha256=digest(body)),
            relocations=dict(path=path, pointer=["models", i, "fields"])))
    for w in registry.load()["windows"]:
        for v in windows:
            if w["target"] == "node115" and w["start"] < v["end"] and v["start"] < w["end"]:
                require(w == v, "overlap " + w["id"])
    print(registry.upsert_windows(windows, shard="research/byte-windows/fp-evm-rpc.json",
          evidence={path:digest(RECORDS.read_bytes()), binary:digest(BODIES.read_bytes())}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", type=Path, nargs="*")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    if args.builds:
        models, misses = extract(args.builds[0])
        for d in args.builds[1:]:
            require(extract(d) == (models, misses), "build drift")
    else:
        doc = json.loads(RECORDS.read_bytes())
        models, misses = doc["models"], doc["excluded_size_mismatches"]
    proof = compare(models, misses)
    binary = readers.image_of(models)
    if args.write:
        require(len({d.resolve() for d in args.builds}) == 2, "two builds")
        RECORDS.write_text(json.dumps(proof, separators=(",", ":"), sort_keys=True)+"\n")
        BODIES.write_bytes(binary)
    require(proof == json.loads(RECORDS.read_bytes()) and binary == BODIES.read_bytes(), "packet drift")
    print(readers.SHA, "builds", len(args.builds), "excluded", len(misses))
    if args.register:
        register(proof)
