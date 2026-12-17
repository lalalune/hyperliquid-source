"""Add or refresh the contract-address registry window in research/byte-windows/fp-bridge.json and pin its evidence."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
WID = "node115-i3917-bridge-arbitrum-contract-registry-154d390"
START, END = 0x154d390, 0x154e96a


def sha(name):
    return hashlib.sha256((HERE / name).read_bytes()).hexdigest()


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    text_va, text_off = 0x1419300, 0x1418300
    target = image[text_off + START - text_va:text_off + END - text_va]
    basis = ("Complete .eh_frame FDE 0x154d390..0x154e96a; 90 RELA fields whose target destinations are each "
             "checked against an FDE start, a .got RELATIVE/GLOB_DAT entry, an equal .rodata literal, an equal "
             "std Location or a base/src/cid.rs Location, or an equal vtable shape")
    window = dict(id=WID, label="Arbitrum Bridge2/Usdc2 contract-address registry with contract_addresses/<chain>.json overlay (0x154d390)",
                  component="bridge", target="node115", start=START, end=END,
                  target_body_sha256=hashlib.sha256(target).hexdigest(),
                  source=dict(path=REL + "/registry.o.bin", encoding="binary", offset=0, length=END - START,
                              body_sha256=sha("registry.o.bin")),
                  source_kind="Rust 1.95.0 probe model of base/src/cid.rs contract_addresses with opaque file_exists, read_json and Display boundaries, thin LTO, unlinked object",
                  boundary_basis=basis, evidence=REL + "/records.json",
                  relocations=dict(path=REL + "/records.json", pointer=["builds", "probe", "relocations"]))
    shard_path = ROOT / "research/byte-windows/fp-bridge.json"
    shard = json.loads(shard_path.read_text())
    for w in shard["windows"]:
        assert w["id"] == WID or not (w["start"] < END and START < w["end"]), w["id"]
    shard["windows"] = [w for w in shard["windows"] if w["id"] != WID] + [window]
    shard_path.write_text(json.dumps(shard, separators=(",", ":")) + "\n")
    index_path = ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text())
    for name in ("records.json", "registry.o.bin"):
        index["evidence_sha256"][REL + "/" + name] = sha(name)
    index_path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
