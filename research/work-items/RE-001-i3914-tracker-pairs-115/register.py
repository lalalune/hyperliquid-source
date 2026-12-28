"""Register just the generic serde_core pair. The five first-party writers already have windows."""
import json
from pathlib import Path
import sys

from check import BODY, DOC, N, PAIR, compare, require, sha, uc
from vaults_registry_i3925 import load, upsert_windows


def register(write):
    root = Path(__file__).resolve().parents[3]
    docs, code = (str(path.relative_to(root)) for path in (DOC, BODY))
    doc = json.loads(DOC.read_bytes())
    require(doc == compare(uc.load_target(), doc["first"], doc["control"]), "comparison")
    require(sha(BODY.read_bytes()) == doc["source_sha256"], "pair bytes")
    row = dict(id="node115-tracker-pair-41c25b0", component="foundation", dependency="vendored-crates",
               target="node115", start=PAIR, end=PAIR+N, target_body_sha256=doc["node_sha256"],
               label="serde_core borrowed pair serializer for a 32-byte key and vote ValueState",
               evidence=docs, source_kind="Rust 1.95.0 ThinLTO serde_core 1.0.229 with rmp-serde 1.3.0",
               source=dict(path=code, encoding="binary", length=N, offset=0, body_sha256=doc["source_sha256"]),
               boundary_basis="Complete #115 FDE, matching CFI and LSDA, six sequence calls and equal Rust symbol",
               relocations=dict(path=docs, pointer=["relocations"]))
    pins = {docs: sha(DOC.read_bytes()), code: sha(BODY.read_bytes())}
    reg = load()
    hits = [w for w in reg["windows"] if w["target"] == "node115" and w["start"] < PAIR+N and PAIR < w["end"]]
    require(hits == [row] or (write and not hits), "overlap or missing pair")
    if write:
        upsert_windows([row], shard="research/byte-windows/dep-vendored-crates-05.json", evidence=pins)
    else:
        require(pins.items() <= reg["evidence_sha256"].items(), "registry digests")


if __name__ == "__main__":
    register(sys.argv[1:] == ["--write"])
