"""Registration of the rebuilt entry 0x2bbc750. The twin 0x5494720 is left to the copy pass."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from vaults_registry_i3925 import load, upsert_windows  # noqa: E402

if __name__ == "__main__":
    body, doc = (HERE / "bodies.bin").read_bytes(), (HERE / "records.json").read_bytes()
    r = json.loads(doc)["records"][0]
    code, evidence = (str((HERE / f).relative_to(ROOT)) for f in ("bodies.bin", "records.json"))
    shas = {code: sha256(body).hexdigest(), evidence: sha256(doc).hexdigest()}
    assert r["source_body_sha256"] == shas[code] and r["comparison"]["relocation_qualified"]
    window = dict(id="node115-re004-bole-summary-2bbc750", label="Lending position summary (0x2bbc750)",
                  component="assets", target="node115", start=r["start"], end=r["end"],
                  target_body_sha256=r["target_body_sha256"],
                  source=dict(path=code, offset=0, length=len(body), encoding="binary", body_sha256=shas[code]),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Exact node #115 .text FDE, rustc STT_FUNC and CFI checked", evidence=evidence,
                  relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    for row in load()["windows"]:
        if row["target"] == "node115" and row["start"] < r["end"] and row["end"] > r["start"] and row != window:
            raise SystemExit(f"overlaps {row['id']}")
    print(upsert_windows([window], "research/byte-windows/fp-assets.json", shas))
