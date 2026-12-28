"""Add or refresh the dispatcher window in research/byte-windows/fp-bridge.json and pin its evidence."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
WID = "node115-i3917-bridge-request-dispatcher-4526230"
START, END = 0x4526230, 0x4526e40


def sha(name):
    return hashlib.sha256((HERE / name).read_bytes()).hexdigest()


def main():
    basis = ("Complete .eh_frame FDE 0x4526230..0x4526e40, 8-slot jump table 0x7d3708, direct calls to the "
             "registered tag encoders and adapter, GOT slots from unique RELATIVE entries")
    source = lambda name: dict(path=REL + "/" + name, encoding="binary", offset=0, length=END - START,
                               body_sha256=sha(name))
    window = dict(id=WID, label="BridgeRequest 8-tag keccak256(abi_encode) dispatcher (0x4526230)",
                  component="bridge", target="node115", start=START, end=END,
                  target_body_sha256=sha("dispatcher.placed.bin"), source=source("dispatcher.placed.bin"),
                  source_kind="Rust 1.95.0 probe model of BridgeRequest::hash with opaque encoder, convert and sponge boundaries, thin LTO, and ELF-based placement",
                  boundary_basis=basis, evidence=REL + "/records.json", relocations=None,
                  prior_candidate=dict(source=source("dispatcher.o.bin"),
                                       source_kind="Rust 1.95.0 probe model of BridgeRequest::hash, unlinked object",
                                       boundary_basis=basis, evidence=REL + "/records.json",
                                       relocations=dict(path=REL + "/records.json", pointer=["function", "relocations"])))
    shard_path = ROOT / "research/byte-windows/fp-bridge.json"
    shard = json.loads(shard_path.read_text(encoding="utf-8"))
    shard["windows"] = [w for w in shard["windows"] if w["id"] != WID] + [window]
    shard_path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
    index_path = ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    for name in ("records.json", "dispatcher.o.bin", "dispatcher.placed.bin"):
        index["evidence_sha256"][REL + "/" + name] = sha(name)
    index_path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
