# RE-002 · JSON error methods in global_constants

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Rebuild the [constants harness](../RE-015-node115-constants-thinlto-byte-matches/)
and keep the [seven original IDs](windows.json) from the
[Wave 4 consolidation](../RE-001-node115-first-party-wave4-consolidation/).
The public compiler symbols identify six serde_json functions and
one serde_core function instantiated in global_constants. Two variant
seeds call a local AwsName visitor. Attribution here concerns the
methods themselves. The prior snapshots, their labels and hashes
remain unchanged. The [Wave 13 raw inputs](../RE-002-node115-rmp-serde-json-monomorph-census/)
independently reproduce the unlinked input for both peek_invalid_type
and fix_position.

| Start | Function | Bytes |
| --- | --- | ---: |
| 0x17762a0 | Deserializer::parse_integer | 391 |
| 0x1776910 | Deserializer::peek_invalid_type | 775 |
| 0x1776dc0 | VariantAccess::variant_seed | 385 |
| 0x1776f50 | VariantAccess::unit_variant | 298 |
| 0x1777080 | UnitVariantAccess::variant_seed | 291 |
| 0x1777fd0 | serde_core::de::Error::unknown_variant | 139 |
| 0x1778060 | Error::fix_position | 85 |

## Placement

Exclude the seven measured code intervals from all placement witnesses.
The [report](linked-comparison.json) keeps eleven disjoint witnesses.
Use the original local build's compiler layout and the external
references of four complete callers. These callers receive no credit.

* AwsName::deserialize and its visit_str method at 0x1773070 and
  0x1774100 call the variant methods and unknown_variant.
* parse_number at 0x1775f50 precedes the aligned integer method.
  deserialize_struct at 0x17771b0 calls the lookahead method and
  position fixer. Their shared references supply error handling,
  string display, deallocation, panic and unwind targets.
* Five earlier linked JSON helpers have unique matches among same-length
  FDEs and unique relative GOT slots. Their packet digests and slices
  are in the report. The unknown_variant formats each occur once.
* Rebuild the 33-entry switch from the compiler's branch offsets and
  the independently located method. Require one aligned match in
  .rodata. Confirm both Expected vtables between two observed panic
  locations using their external formatters and the compiler's
  `variant identifier` and `unit` literals.
* In the adjacent source-location records the integer overflow location
  agrees with de.rs line 497 column 43. The read.rs record has line
  **570** in the node and **597** in the public build. Both have column
  9. The shared external reference resolves the location pointer.
  Paths and the complete source-location data remain different.

## Checks

The compiler inputs match 2,193 of 2,364 bytes before placement.
Applying 24 PLT32, 13 GOTPCREL and 11 PC32 fields gives
**2,364 of 2,364 bytes** without masks. Rebuilding the CIE and FDE
references separately reproduces all seven unwind records. The
position fixer also has a matching 12-byte LSDA.

Every one-byte start shift fails. Flipping one bit at each source
offset fails or invalidates a compiler relocation. Every one of the
132 switch-byte mutations fails. Moving each destination by eight
gives 51 differences across 48 trials. The 347 alternative destination
trials all fail, with 998 byte differences.

## Offline replay

The [build script](compile.py) extracts the original harness literals
from the digest-pinned verifier and uses the retained [lock](probe.lock)
with Cargo offline. This preserves serde 1.0.229, serde_json 1.0.154
and the existing tikv-jemallocator configuration. The lock fixes
the reproduction environment. The node's original Cargo.lock is unknown.

Run with Rust 1.95.0, matching cached crates, a native C toolchain,
Python 3.14 and Capstone 5.0.7. Each build path must be new.

```sh
set -e
p=research/work-items/RE-002-node115-constants-json-errors-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d/a"
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d/b"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) also records the independent comparison
with objects from the locked original verifier. Neither probe nor
node was run. Remaining methods, data, dynamic libraries and whole-ELF
identity stay open.
