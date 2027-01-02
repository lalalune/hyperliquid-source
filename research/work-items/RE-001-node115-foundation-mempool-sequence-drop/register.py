"""RE-001 #3906. Only the previously uncovered alloc bulk_push can be added."""
import json
from pathlib import Path
import sys

from verify import digest, state, walk

sys.path.insert(0, "tools")
from vaults_registry_i3925 import load, upsert_windows

if not __debug__ or len(sys.argv) != 4:
    raise ValueError("provide two split builds and --record, --compare, --register or --check")

left, right = map(Path, sys.argv[1:3])
if not (left.resolve() != right.resolve()):
    raise AssertionError()
mode = sys.argv[3]
if not (mode in ("--record", "--compare", "--register", "--check")):
    raise AssertionError()
target = state.Target()
rows, calls = walk(target, left)
if not ((rows, calls) == walk(target, right)):
    raise AssertionError()
if not (len(rows) == 28 and all(ok for ok, _ in rows.values())):
    raise AssertionError()
a = 0x357f3a0
if not (calls[0x387ad49] == a):
    raise AssertionError()
_, row = rows[a]
if not (row[3] == 1715 and "bulk_push" in row[2] and len(row[9]) == 30):
    raise AssertionError()
relocs = [dict(offset=x, kind=k, width=4, addend=-4, destination=d, relative=r)
          for x, k, d, r in row[9]]
base = Path(__file__).resolve().parent.relative_to(Path.cwd())
binary, document = base/"bulk.bin", base/"bulk.json"
body = bytes.fromhex(row[11])
if not (digest(body) == row[4]):
    raise AssertionError()
record = dict(target_sha256=state.SHA, start=a, end=target.fde[a],
              symbol=row[2], source_body_sha256=row[4], target_body_sha256=row[5],
              raw_equal_bytes=row[6], equal_non_relocation_bytes=row[7],
              frame=row[10], relocations=relocs,
              direct_calls={hex(x): hex(d) for x, d in calls.items() if a <= x < target.fde[a]})
data = (json.dumps(record, indent=2)+"\n").encode()
print(state.SHA, hex(a), len(body), row[6], row[7], digest(body), digest(data))
if mode == "--record":
    binary.write_bytes(body)
    document.write_bytes(data)
    sys.exit()
if not (binary.read_bytes() == body and document.read_bytes() == data):
    raise AssertionError()
if mode == "--compare":
    sys.exit()
entry = dict(id="node115-foundation-mempool-bulk-357f3a0", target="node115",
             component="foundation", dependency="rust-alloc", start=a, end=target.fde[a],
             label="alloc BTreeMap bulk_push for timestamped transaction rows (0x357f3a0)",
             source_kind="Rust 1.95.0 ThinLTO typed L1Map probe with BTreeMap split_off retained",
             evidence=str(document), target_body_sha256=row[5],
             source=dict(path=str(binary), encoding="binary", offset=0,
                         length=len(body), body_sha256=row[4]),
             boundary_basis="Full #115 FDE, constructor call at 0x387ad49, complete STT_FUNC and LSDA",
             relocations=dict(path=str(document), pointer=["relocations"]))
pins = {str(binary): digest(body), str(document): digest(data)}
registry = load()
hits = [w for w in registry["windows"] if w["target"] == "node115"
        and w["start"] < target.fde[a] and w["end"] > a]
if mode == "--register" and not hits:
    upsert_windows([entry], shard="research/byte-windows/dep-rust-alloc-02.json", evidence=pins)
else:
    if not (hits == [entry] and pins.items() <= registry["evidence_sha256"].items()):
        raise AssertionError()
