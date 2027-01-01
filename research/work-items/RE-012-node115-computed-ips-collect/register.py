"""Write the RE-012 computed-IP collect and Map::next windows into its shard and pin its evidence in research/byte-windows.json.

Rerunnable: take main's research/byte-windows.json on a conflict and run this again.
"""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = "research/byte-windows/node-runtime-computed-ips-collect.json"
INDEX = ROOT / "research/byte-windows.json"


def sha(path):
    return hashlib.sha256((ROOT / path).read_bytes()).hexdigest()


def main():
    proof = json.loads((HERE / "bindings.json").read_text(encoding="utf-8"))
    record, nxt = proof["records"]
    window = dict(
        id="node115-node-runtime-computed-ips-collect-5b95f50",
        label=("alloc (rustc-1.95.0-sysroot) Vec<([u8; 20], Ipv4Addr)>::from_iter of the computed-IP filter iterator "
               "(Map<FilterMap<SmallMapIter, BTreeSet member test>, private/public IP translate>; first element, "
               "allocation of four 24-byte rows, then the extend loop) [stand-in key/value types]; callee "
               "Map::next 0x5ab7c60, only caller 0x5b2aa70 (0x5b95f50)"),
        component="node-runtime",
        dependency="rust-alloc",
        target="node115",
        start=record["start"],
        end=record["end"],
        target_body_sha256=record["target_body_sha256"],
        source=dict(path=REL + "/rebuilt.hex", encoding="hex", offset=0, body_sha256=record["source_body_sha256"]),
        source_kind="sysroot-crate rebuild",
        boundary_basis="Complete 115 420-byte FDE; only direct call site 0x5b2aea6 in FDE 0x5b2aa70",
        evidence=REL + "/bindings.json",
        relocations=dict(path=REL + "/bindings.json", pointer=["records", 0, "relocations"]),
    )
    window_next = dict(
        id="node115-node-runtime-computed-ips-next-5ab7c60",
        label=("core (rustc-1.95.0-sysroot) <Map<FilterMap<SmallMapIter, BTreeSet member test>, F> as Iterator>::next "
               "of the computed-IP filter: out-of-line find_map 0x543f480, then the inlined peer-IP translate "
               "(local_main flag; 10/8, 192.168/16, 172.16/12 private test; per-direction LazyLock pair table scan) "
               "writing Option<([u8; 20], Ipv4Addr)> [stand-in key/value types]; only caller from_iter 0x5b95f50 (0x5ab7c60)"),
        component="node-runtime",
        dependency="rust-core",
        target="node115",
        start=nxt["start"],
        end=nxt["end"],
        target_body_sha256=nxt["target_body_sha256"],
        source=dict(path=REL + "/rebuilt.hex", encoding="hex", offset=nxt["source_offset"],
                    body_sha256=nxt["source_body_sha256"]),
        source_kind="sysroot-crate rebuild",
        boundary_basis="Complete 115 512-byte FDE; direct call sites 0x5b95f6c and 0x5b96044 in from_iter 0x5b95f50",
        evidence=REL + "/bindings.json",
        relocations=dict(path=REL + "/bindings.json", pointer=["records", 1, "relocations"]),
    )
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[window, window_next]), separators=(",", ":")) + "\n", encoding="utf-8")
    index = json.loads(INDEX.read_text(encoding="utf-8"))
    if SHARD not in index["shards"]:
        index["shards"].append(SHARD)
    for name in ("rebuilt.hex", "bindings.json"):
        index["evidence_sha256"][REL + "/" + name] = sha(REL + "/" + name)
    INDEX.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
    for w in (window, window_next):
        print("registered", w["id"], hex(w["start"]), w["end"] - w["start"], "bytes")


if __name__ == "__main__":
    main()
