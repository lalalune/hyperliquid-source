"""Add or refresh this packet windows in research/byte-windows/fp-bridge.json and pin its evidence."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300
BASIS = "Complete .eh_frame FDE; every RELA field destination read from the target is checked against an FDE start, a .got RELATIVE or GLOB_DAT entry, an equal .rodata literal, an equal std Location or a base/src/cid.rs Location, or an equal vtable shape"
KIND = "Rust 1.95.0 probe model of the base/src/cid.rs contract registry with opaque file_exists, read_json, key and parse boundaries and a strum-derived EvmChain Display, thin LTO, unlinked object"
KIND_LTO = "Rust 1.95.0 probe model of the base/src/cid.rs contract registry built as an rlib (with root-module filler functions) linked into a bin with cross-crate thin LTO (codegen-units 4), post-LTO unlinked object"
WINDOWS = [
    ("contract_addresses", "node115-i3917-bridge-arbitrum-contract-registry-154d390",
     "Arbitrum Bridge2 and Usdc2 contract-address registry with the per-chain contract_addresses json overlay, 0x154d390"),
    ("outer_fold", "node115-i3917-bridge-cid-registry-chain-fold-155c8d0",
     "Contract registry per-chain conversion fold over the EvmChain map IntoIter, 0x155c8d0"),
    ("inner_fold", "node115-i3917-bridge-cid-registry-row-fold-155cd10",
     "Contract registry row fold, short-string key and 20-byte address parse per entry, 0x155cd10"),
    ("evm_chain_display", "node115-i3917-bridge-evm-chain-display-1603620",
     "EvmChain Display (strum derive): jump table over 11 chain names, Formatter::pad per arm, 0x1603620"),
    ("outer_collect", "node115-i3917-bridge-cid-registry-chain-collect-1533700",
     "Contract registry per-chain collect, BTreeMap<EvmChain, BTreeMap<Cid, H160>> FromIterator with stable sort via GOT, 0x1533700"),
    ("from_iter", "node115-i3917-bridge-cid-registry-row-collect-1533a00",
     "Contract registry row collect, BTreeMap<Cid, H160> FromIterator with stable sort via GOT, 0x1533a00"),
]
BUILD = dict(from_iter="lto", outer_collect="lto")
DEPENDENCY = ("from_iter", "outer_collect")  # alloc BTreeMap FromIterator instances: rust-alloc code, not first-party credit


def sha(data):
    return hashlib.sha256(data).hexdigest()


def window(image, records, name, wid, label):
    build = BUILD.get(name, "probe")
    rec = records[build][name]
    start, end = int(rec["start"], 16), int(rec["end"], 16)
    body = (HERE / (name + ".o.bin")).read_bytes()
    target = image[TEXT_OFF + start - TEXT_VA:TEXT_OFF + end - TEXT_VA]
    source = dict(path=REL + "/" + name + ".o.bin", encoding="binary", offset=0, length=end - start, body_sha256=sha(body))
    relocations = dict(path=REL + "/records.json", pointer=[build, name, "relocations"])
    return dict(id=wid, label=label, component="bridge", target="node115", start=start, end=end,
                target_body_sha256=sha(target), source=source, source_kind=KIND_LTO if build == "lto" else KIND, boundary_basis=BASIS,
                evidence=REL + "/records.json", relocations=relocations,
                **(dict(dependency="rust-alloc") if name in DEPENDENCY else dict()))


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    records = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    shard_path = ROOT / "research/byte-windows/fp-bridge.json"
    shard = json.loads(shard_path.read_text(encoding="utf-8"))
    ids = [w[1] for w in WINDOWS]
    keep = [w for w in shard["windows"] if w["id"] not in ids]
    new = [window(image, records, *w) for w in WINDOWS]
    for w in keep:
        for n in new:
            assert not (w["start"] < n["end"] and n["start"] < w["end"]), w["id"]
    shard["windows"] = keep + new
    shard_path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
    index_path = ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    index["evidence_sha256"].pop(REL + "/registry.o.bin", None)
    for name in ["records.json"] + [w[0] + ".o.bin" for w in WINDOWS]:
        index["evidence_sha256"][REL + "/" + name] = sha((HERE / name).read_bytes())
    index_path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
