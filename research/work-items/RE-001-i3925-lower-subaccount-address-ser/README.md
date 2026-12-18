# RE-001 / RE-007 #3925: lower SubAccount serializer Address boundary

Target: Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `9b586d10f9`. Component vaults; assigned start-address slice below
`0x3800000`. MIT, static analysis only. Intended files: this packet only.

## Result

The unregistered 395-byte FDE `[0x274c270,0x274c3fb)` serializes the
SubAccount-shaped record through an **Address newtype**, unlike the plain
hexadecimal User in the older action-and-subaccount serializer harness.
This resolves a source-shape difference to preserve in the next comparison.
The independent Rust candidate still does not match; no window, byte credit,
owner change, denominator closure or gate change is requested.

`verify.py` authenticates the target, validates actual FDE bounds, decodes all
106 instructions, pins eight calls and five literal references, and pins the
three direct calls from FDE `[0x2248b10,0x2249947)` at `0x22490ff`, `0x224940e`
and `0x22494a8`. The existing owner ledger identifies that caller and record.
The materialized registry (inline rows plus all shards) has no overlap here.

## Observations and inference

The record writes keys `n`, `s`, `m`. The last two values are at record offsets
24 and 44. Both load the seven-byte `.rodata` literal `Address` at `0x5ed201`
and call the 219-byte FDE `[0x2277b70,0x2277c4b)` at `0x274c35c` and `0x274c3a5`.
That helper tests the ten-byte `_ExtStruct` name, then takes an ordinary path
which creates a 42-byte buffer, calls through GOT `0x64e4d08` with input length
20 and skip-leading-zero false, and calls the string writer `0x25e8750`.
The other branch implements special extension handling. Raw disassemblies
are retained in `target.asm` and `helper.asm`.

The inference is `serialize_newtype_struct::<H160>("Address", value)`,
consistent with rmp-serde's special-name branch. This does not identify the
original crate or prove the transitive conversion helper. Source field names
come from earlier SubAccount evidence. The test checks the candidate's named
and compact encodings; it is not an executed target differential test.

## Source and negative comparison

`harness/` uses an independently authored `Address(H160)` derive and the
MIT hex conversion already used by the relationship-pretty-json packet.
Rust 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units,
`RUSTFLAGS=-C save-temps`, offline and locked. Dependencies are the committed
serde 1.0.229 and rmp-serde 1.3.0 source and their actual dependencies.
The earlier harness could not build offline because impl-serde was absent
from the cache. Local path patches use existing vendored source; no imported
files, tools or architecture were modified.

Two clean target directories produce identical complete candidate bodies and
RELA records, retained as hashes and metadata in `candidates.json`. The
candidate lengths are 724, 799, 3 and 799 bytes, versus 395 target bytes. No
truncation, placement, relocation normalization or matching-byte count is used.
The 3-byte specialization is not the complete target. These failures are
part of the result, not a reconstruction claim. Earlier transient probes
produced 410-byte inlined bodies; those probes are not reproducible claims.

Fifteen negative controls change each of eight call destinations, each of
five literal references, and both FDE boundaries. All are rejected below
the whole-image hash check. `verify.py` runs two clean builds on every replay;
`--record` explicitly refreshes only the candidate metadata snapshot.

The two clean builds must still be exactly equal as raw JSON. Only comparison
with the persisted candidate snapshot uses a canonical multiset: terminal Rust
symbol hashes, which depend on the checkout path, are removed from candidate
and relocation symbols, and candidate rows are sorted. Body hashes and lengths,
relocation list order, scalar fields, destination base names, and target bytes
remain exact. The raw snapshot recorded by `--record` is not canonicalized.

## Replay and limits

From the repository root:

```sh
python3 -Bu research/work-items/RE-001-i3925-lower-subaccount-address-ser/verify.py
python3 -Bu tests/test_lower_subaccount_address_verifier_115.py
CARGO_TARGET_DIR="$PWD/work/vaults-lower-rmp/tests" cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3925-lower-subaccount-address-ser/harness/Cargo.toml
(cd research/work-items/RE-001-i3925-lower-subaccount-address-ser && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 5.0.7 and GNU objdump 2.42. `offline.log` holds the
successful packet replay; `checks.log` holds repository check outcomes. No
captured binary, private fixture, key, networking service or chain action ran.
All helper bodies, compiler partitioning, serializer error paths and the full
vaults identity gate remain open. Next reproduce the out-of-line newtype
serializer with its exact callee bindings before registering this FDE.
