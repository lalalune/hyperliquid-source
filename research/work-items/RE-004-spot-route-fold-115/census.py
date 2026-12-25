"""Register only the previously uncovered spot route iterator functions."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
WINDOW_PREFIX = "node115-re004-spot-route-fold-"
NEW = [(0x58688C0, 525, "IntoIter try_fold"), (0x5962040, 262, "from_iter_in_place")]


def build_delta(records, blob, census_sha):
    assert [r["start"] for r in records[2:]] == [0x5948190, 0x5953a30]
    code, evidence = [str(HERE.relative_to(ROOT) / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, (va, n, name) in enumerate(NEW):
        r = records[i]
        assert r["start"] == va and r["end"] == va + n and r["comparison"]["relocation_qualified"]
        off = r["source_offset"]
        assert sha256(blob[off:off+n]).hexdigest() == r["source_body_sha256"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(va, "x"),
            label=f"Rust 1.95.0 Vec {name} with spot pair conversion ({va:#x})",
            component="assets", dependency="rust-alloc", target="node115", start=va, end=va+n,
            target_body_sha256=r["target_body_sha256"],
            source=dict(path=code, offset=off, length=n, encoding="binary", body_sha256=r["source_body_sha256"]),
            source_kind="sysroot-crate rebuild",
            boundary_basis="Exact node #115 .text FDE and rustc STT_FUNC, CFI and LSDA agree",
            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: sha256(blob).hexdigest(), evidence: census_sha})


if __name__ == "__main__":
    from vaults_registry_i3925 import load, upsert_windows

    doc = (HERE / "census.json").read_bytes()
    body = (HERE / "bodies.bin").read_bytes()
    delta = build_delta(json.loads(doc)["records"], body, sha256(doc).hexdigest())
    for row in load()["windows"]:
        for w in delta["windows"]:
            if row["target"] == "node115" and row["start"] < w["end"] and row["end"] > w["start"]:
                if row != w:
                    raise ValueError(f"Overlaps {row['id']}")
    print(upsert_windows(delta["windows"], "research/byte-windows/dep-rust-alloc-02.json", delta["evidence_sha256"]))
