# RE-008 #3926 peer reconstruction and staking overlap checks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static Python 3.12.3 runs from the repository root at
`2e257cd2cccb84e1a56d54dfdff53d3470824b8d` before and after the two test edits.
Paths in tracebacks are relative to the checkout.
The same four unittest checks passed again on cfdda2ba8a930bfe01a271dd323324f77e70a529 with the patch.

After the split in 7df172994096f32f14b0fb033baf71905e615456, the 756 inline
rows omit every peer ID and every staking/consensus interval in these tests.
The peer partition guard rejects an empty set. The staking test silently
accepts a simulated dependency at ColdHardVoter [0x24207a0, 0x24207b9).
Loading all 38 shards restores 116 peer IDs and 193 exact intervals.
The peer comparator takes a flat file, so both entry points receive a
temporary copy of the materialized registry. The staged replay still checks
placed and rejected bytes and the full comparison record.

## Reproduction

With the #115 index and FDE index present, run both commands on each revision.
The last assertion traceback in after.log is the expected rejection of a
separate in-memory overlap control. No registry file is edited.

```sh
python3 -m unittest -v tests/test_consensus_i3926_peer_relocations_115.py tests.test_consensus_staking_byte_matches_115.TestConsensusStakingByteMatches115.test_disjoint_from_byte_windows_and_other_stream_packets
PYTHONPATH=. python3 - <<'PY'
import json
from pathlib import Path
from unittest.mock import patch
from tests.test_consensus_staking_byte_matches_115 import TestConsensusStakingByteMatches115 as Case
read = Path.read_bytes
for name in json.loads(Path("research/byte-windows.json").read_text())["shards"]:
    shard = Path(name).resolve()
    data = json.loads(read(shard))
    row = next((w for w in data["windows"] if w["start"] == 0x24207a0), None)
    if row:
        break
assert row and row["end"] == 0x24207b9 and "dependency" not in row
print(name, row["id"])
row["dependency"] = "negative-control"
with patch.object(Path, "read_bytes", lambda path: json.dumps(data).encode() if path == shard else read(path)):
    Case().test_disjoint_from_byte_windows_and_other_stream_packets()
print("Accepted simulated dependency overlap")
PY
```

## Target comparison

The first peer interval [0x274cc00, 0x274ce3d) is RoundMap. All addresses
are ELF VAs. Raw comparison of placed bytes uses no masks. Only 18/116
peer windows are exact, with 51,498/52,272 equal bytes. The remaining 98
still differ. See comparison.json in the parent packet for relocation sites.
The 193 staking/consensus target hashes and four corruption controls were
checked without recompilation. No whole-component or gate claim.

blockers.log excerpts the initial sweep, make doctor and the subsequent
RE-006 digest failure from the seven peer, staking overlap and bound checks.
The initial sweep at fdec9435cdf3f8400b672f1444ed8fe737f985e6 used
`python3 -m unittest -v tests/test_consensus_i3926*115.py tests/test_consensus_staking_byte_matches*.py`.
Capstone was missing for wave 2 and serialization, and Rust 1.95.0 was
unavailable for bincode, signing and staking rebuilds. The stored byte
comparisons below do not establish fresh builds. An intervening RE-006
pin mismatch at 647ff23d29d6fa7caca1855da69d3ce8353866e3 was resolved
upstream by 3a9ef97f0. Upstream 02ffe530d covered bound, wave 2 and
serialization. Recheck the remaining rebuilds with their pinned dependencies.

Commands for target.log follow.

```sh
mkdir -p work/re008-3926
python3 -m unittest -v tests/test_consensus_i3926_bound_relocations_115.py
set -e
python3 -V
sha256sum artifacts/node/115/hl-node
python3 -O research/work-items/RE-008-i3926-consensus-bound-relocations/rebuild.py --check
PYTHONPATH=tools:. python3 - <<'PY'
import hashlib, json
from pathlib import Path
import byte_progress
from elf_index import sections
from tests import test_consensus_staking_byte_matches_115 as staking
inline = json.loads(Path("research/byte-windows.json").read_bytes())
full = byte_progress.load_registry(Path.cwd())
print("shards, inline, total:", len(inline["shards"]), len(inline["windows"]), len(full["windows"]))
image = Path("artifacts/node/115/hl-node").read_bytes()
text = next(s for s in sections(image) if s["name"] == ".text")
for name in ("bound-relocations", "peer-relocations", "relocations-wave2", "serialize-relocations"):
    packet = Path("research/work-items/RE-008-i3926-consensus-" + name)
    rows = json.loads((packet/"comparison.json").read_bytes())["records"]
    ids = {r["id"] for r in rows}
    placed = (packet/"placed.bin").read_bytes()
    equal = total = exact = 0
    for r in rows:
        a, b = r["start"], r["end"]
        off = text["offset"] + a - text["address"]
        body = image[off:off+b-a]
        assert hashlib.sha256(body).hexdigest() == r["target_body_sha256"]
        pos = r.get("placed_offset", r.get("source_offset"))
        src = placed[pos:pos+b-a]
        assert len(src) == len(body) == b-a
        exact += src == body
        equal += sum(x == y for x,y in zip(src,body))
        total += len(body)
    print(name, "inline/full IDs", *(sum(w["id"] in ids for w in doc["windows"]) for doc in (inline,full)))
    print("first VA [start,end)", hex(rows[0]["start"]), hex(rows[0]["end"]), "raw windows", exact, "/", len(rows), "raw bytes", equal, "/", total)
records = json.loads(staking.RECORDS_JSON.read_bytes())
mod = staking._load_verify()
mod.verify_records(records, image, rebuild=False)
ranges = {(int(w["start_va"],16), int(w["end_va"],16)) for w in records["windows"]}
print("staking/consensus inline/full ranges", *(sum((w["start"], w["end"]) in ranges for w in doc["windows"]) for doc in (inline,full)))
print(records["summary"], "negative controls", mod.run_negative_controls(records, image))
Path("work/re008-3926/full.json").write_text(json.dumps(full))
PY
python3 research/work-items/RE-008-i3926-consensus-peer-relocations/rebuild.py --self-test --registry work/re008-3926/full.json
```
