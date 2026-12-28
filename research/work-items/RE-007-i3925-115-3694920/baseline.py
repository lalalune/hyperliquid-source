"""Read only the prior decision, window and placed candidate."""
from pathlib import Path
from hashlib import sha256, file_digest
import json

root = Path("research")
prior = root / "work-items/RE-001-node115-vaults-binary-inventory/weak.tsv"
print(next(row for row in prior.read_text(encoding="utf-8").splitlines() if row.startswith("0x3694920\t")))
rows = json.loads((root / "byte-windows/vaults-lead.json").read_text(encoding="utf-8"))["windows"]
[w] = [r for r in rows if r["start"] == 0x3694920]
print(w["id"], w["label"])
s = w["source"]
assert s["path"] == "research/work-items/RE-001-node115-agy-vaults-relocation-fields/placed.bin"
with open(s["path"],"rb") as f:
    f.seek(s["offset"])
    placed = f.read(s["length"])
with open("artifacts/node/115/hl-node","rb") as f:
    print(sha256_file := file_digest(f,"sha256").hexdigest())
    assert sha256_file == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    f.seek(w["start"]-4096)
    target = f.read(w["end"]-w["start"])
assert placed == target and len(target) == 649
assert sha256(target).hexdigest() == w["target_body_sha256"] == s["body_sha256"]
print("prior raw equal",len(target),sha256(target).hexdigest())
