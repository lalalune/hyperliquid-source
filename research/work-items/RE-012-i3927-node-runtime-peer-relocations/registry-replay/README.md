# RE-012 #3927 — replay node-runtime comparisons after registry sharding

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static Python 3.12.3 checks on `e038719f5673328ccd3319114959fef824006777`,
before and after the test changes. Sharding began at
`7df172994096f32f14b0fb033baf71905e615456`. The direct JSON readers missed
shard rows. Staging now loads the full registry and the unchanged packet
self-tests receive the same materialized input via their existing
`--registry` option. Calling those scripts without that option still uses
their original reader.

## Observations

Original ELF VAs, exclusive ends. The first missing NodeMetadata row
`0x15b8b30..0x15b8b49` belongs to the 32 expecting windows. The first
missing FirewallEntry row `0x29b0290..0x29b02a9` belongs to the 25 peer
windows. Both intervals match the #115 FDE index. The existing packet
comparison.json files retain relocation records and
body hashes. Replay matched 800/800 bytes across 32 expecting windows and
4,878/5,104 across 25 peer windows (12 raw-equal, 13 qualified only).
The 60 residual peer relocations and one ambiguous expecting reference
remain open. Shift, bit-flip and reversibility controls ran unchanged.

The gossip lookup missed `node115-vendor-6305940`. The recorded r15 group
at `0x6305940..0x6307c34` matches the complete 8,948-byte inflate dependency
window and ELF hash. This identifies a dependency among the four recorded
three-offset groups. It adds no first-party coverage.

## Reproduction

From the repository root with the #115 FDE index from `make fde-index`,
run the same tests before and after the patch. See offline.log for raw
excerpts with the large assertion dictionaries omitted.

```bash
python3 -B -m unittest -v tests/test_node_runtime_i3927_expecting_refs_115.py tests/test_node_runtime_i3927_peer_relocations_115.py
python3 -B -m unittest -v tests/test_node_runtime_i3927_bound_relocations_115.py tests.test_node_runtime_i3927_hl_node_cli_validators_and_opts_115.TestNodeRuntimeI3927HlNodeCliValidatorsAndOpts115.test_staged_byte_progress_coverage
sha256sum artifacts/node/115/hl-node
PYTHONPATH=tools python3 -B - <<'PY'
import json
from pathlib import Path
from byte_progress import load_registry
r = load_registry(Path.cwd())
print(len(r["windows"]), "materialized windows")
with open("work/i3927/materialized.json", "w") as f:
    json.dump(r, f)
PY
for p in research/work-items/RE-012-i3927-node-runtime-{expecting-refs,peer-relocations}; do
    python3 -B "$p/rebuild.py" --self-test --registry work/i3927/materialized.json
done
```

Capstone was unavailable for the full gossip scanner, wave 2 and serialize
checks. Rust 1.95.0 was unavailable for the CLI rebuild. The bound test
already had upstream repair fd79d8027. CLI staging passed unchanged after
the unrelated order-book digest repair 3a9ef97f0. Recheck the full census
with Capstone. The following isolated replay runs only the existing lookup
method against recorded groups, verifying the selected bytes independently.
It does not regenerate sites or exercise the omission control.

```bash
python3 -B -m unittest -v tests/test_node115_gossip_cache_direct_store_census.py
PYTHONPATH=tools python3 -B - <<'PY'
import hashlib, json, textwrap, unittest
from pathlib import Path
from byte_progress import load_registry
from elf_index import sections
ROOT = Path.cwd()
case = unittest.TestCase()
case.records = json.loads(Path("research/work-items/RE-012-node115-gossip-cache-direct-store-census/records.json").read_text())
elf = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(elf).hexdigest() == case.records["target_sha256"]
text = next(s for s in sections(elf) if s["name"] == ".text")
g = next(g for g in case.records["triple_groups"] if g["fde_start"] == 0x6305940)
a = g["fde_start"] - text["address"] + text["offset"]
n = g["fde_end"] - g["fde_start"]
assert hashlib.sha256(elf[a:a+n]).hexdigest() == g["fde_sha256"]
print(hex(g["fde_start"]), hex(g["fde_end"]), n, g["fde_sha256"], flush=True)
src = Path("tests/test_node115_gossip_cache_direct_store_census.py").read_text()
method = src[src.index("    def test_inflate_candidate"):src.index("    def test_site_omission")]
exec(textwrap.dedent(method))
test_inflate_candidate_matches_registered_dependency_window(case)
print("PASS inflate dependency lookup against recorded group and ELF")
PY
```

No changes to masks, evidence inputs, counts or acceptance gates. No
captured execution, new Rust build or whole-node identity claim.
