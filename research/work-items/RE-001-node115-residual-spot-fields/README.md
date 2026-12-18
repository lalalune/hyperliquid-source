# RE-001 #3929 SpotMeta ta2 MessagePack map fields

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the two unattributed map fields below the ta2 sequence be separated
from other borrowed map writers of the same sizes?

## Observations

The SpotMeta writer 0x2926290 calls the ta2 field 0x2940cc0 at
0x292667f. The latter calls 0x2234950 at 0x2940dd6. At 0x2234cd2 the
sequence calls 0x2928d10. Its two calls below identify distinct complete
.text FDEs in RE-001-node115-fde-residual-ledger-s3. See the SpotMeta
and ta2 matches in RE-009-i3923-abci-relocations-wave2-115. The key
bytes at 0x5feb7c spell tes, trs, tea, erc, ie, wo, ts in sequence.

| Call | FDE, end exclusive | Literal | Pair stride | collect_seq | Raw | Outside RELA |
|---|---|---|---:|---|---:|---:|
| 0x2928f1a | 0x293e980..0x293ea98 | wo at 0x5feb8a | 16 | 0x2205cc0 | 268/280 | 268/268 |
| 0x2928f57 | 0x293fcb0..0x293fdd1 | h at 0x5fe990 | 40 | 0x2249950 | 277/289 | 277/277 |

Both test named mode at serializer +11, then conditionally call
0x25e8750 (write_str) at +0x36 before constructing an iterator. The
16-byte shape scales each index by 16. The other forms 5 times each
index before scaling by eight. See RE-001-i11355-w11n29-vault-copy-stride-rejection
for the prior negative control against unrelated field instances.

## Interpretation and controls

The rmp-serde 1.3.0 SerializeStruct::serialize_field monomorphizations
belong to vendored-crates under foundation. The independent reader model
in RE-001-node115-l1map-hinted-rows/harness/l/src/spot_evm.rs suggests
Aqav2TokenInfo maps from a day to Wei or Aqav2DayHistory. We use i32
day keys and u64 amounts to test these layouts. The probe uses two
derived parents to share each field with one fixed key. Parent strings
are stand-ins. Neither parent is claimed. Iterator code reuses the MIT
RE-010-i3925-vaults-states/map.patch with inline iter. Direct construction
of the two-arm iterator in a preliminary probe gave 303 and 306 bytes.

comparison.json records complete target bytes, callers, STT_FUNC names,
unwind checks and six compiler relocation slots. bodies.bin contains
only unlinked compiler output. Each body has one PC32 to the verified
object key and two PLT32 calls, all four bytes with addend -4. Resolving
to observed destinations reproduces both unique raw target bodies.
This check uses target destinations and does not predict linker layout.
Every non-slot byte rejects a low-bit mutation. Each operand mutation
passes masking but fails destination equality. Shortening each frame by
one byte fails the unwind comparison. Tests cover both representations,
empty and populated sequences, named and positional encodings.

## Replay

From repository root on Linux x86-64 with Rust 1.95.0, locked offline
ThinLTO, overflow checks, 16 dependency units and three probe units,
Python 3, Capstone and pyelftools. Only the independent tests execute.

    set -eo pipefail
    p=research/work-items/RE-001-node115-residual-spot-fields
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/build.sh" work/spot-left
    bash "$p/build.sh" work/spot-right
    python3 "$p/check.py" work/spot-left work/spot-right | diff -u "$p/offline.log" -
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

For initial registration append --register to check.py and run make catalogue.

## Gaps

Local write_str measures 447 versus 1184 bytes. Local collect_seq
measures 2011 versus 1131 for wo and 2042 versus 1451 for h. Separate
comparisons exist in RE-002-node115-rmp-encode-link and
RE-002-i3929-l1map-rmp-sequences. No helper, parent, vtable, data or
global unwind credit. Exact Rust types, day encoding and history semantics
remain open. Next reconcile the row encoders under both collect_seq calls.
