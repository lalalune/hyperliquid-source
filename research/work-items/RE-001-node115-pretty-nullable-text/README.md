# RE-001 #3929 — Optional strings in pretty vote variants

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 6cd3e447ba. Two empty-attribution residual-ledger-s3 rows.
Foundation research allocation, dependency vendored-crates.

## Observations

Both windows cover complete .text FDEs. Addresses are hexadecimal ELF
VAs and ends are exclusive. census.json retains caller bytes and the
literal loads at all eight direct calls in 46b9320..46bae39.

| FDE | Field | Variant and call | Raw equal | Stable equal |
| --- | --- | --- | --- | --- |
| 4732b70..4732d1a | RSI | aaa g 46b9477, aaa v 46b949b, HH h 46b97f6 | 378/426 | 378/378 |
| 47332c0..4733471 | d at 7da15d | ss 46b9765, tt 46b9c4b, qq 46b9f5f, rr 46ba304, uu 46bab58 | 381/433 | 381/381 |

Each calls 4713ba0 for a one-byte key. A first value word of 2^63
selects null. Otherwise the writer passes the pointer at +8 and length
at +16 to 46708b0 between quotes. Both have panic references to
7db8e6 and Locations 6494348 and 6493ad0 for serde_json/src/ser.rs
747:42 and 664:42. These match the unreachable raw-value branches
of SerializeStructVariant::serialize_field and SerializeMap::serialize_value.

## Interpretation and comparison

This fits the optional string representations of duration and description
in src/node115-alt-trading-action-serialize/src/vote_global.rs. The Rust
probe specializes Compound with PrettyFormatter. Its wrapper dispatches
Option<String> to serialize_str or serialize_none. The dynamic key type
accepts a single UTF-8 byte from an immutable static string, reflecting
the observed callers. Original nominal types remain inferred.
Derived wrappers gave 420 and 429 bytes with an earlier writer load.
Using two ordinary string calls produced 424 bytes with a different
success return. The measured release profile uses ThinLTO, one unit,
checked overflow and the existing jem_abi probe. specialize() changes
only inline attributes in temporary copies of serde_core 1.0.229 and
serde_json 1.0.154. These are experimental compilation choices.

Two clean builds agree. bodies.bin contains unlinked compiler output.
All 759 stable bytes match. Only the 25 compiler PC32, PLT32 and
GOTPCREL four-byte fields with addend -4 are excluded. census.json
retains target bytes, raw differences, operand destinations and CIE
and CFA programs. Both frames agree without LSDA. Changing each stable
byte fails comparison. Changing each masked displacement changes the
checked destination. Substituting the fixed writer for the dynamic one
or shortening a frame fails. Rust controls exercise null, empty and
escaped values and reject empty and multibyte keys.

The 552-byte escape helper qualifies separately. Key and reserve helpers
differ (517 vs 520 and 127 vs 142 bytes). No credit here for helpers,
callers, deeper data references, vtables, final placement or whole-ELF
unwind layout. Both fields are relocation-qualified. No gate request.
Next compare the XX n field at 4732eb0 and its four tag pointers.

## Reproduce

From repository root on x86_64-unknown-linux-gnu with rustc 1.95.0
59807616e, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7 and GNU c++filt
2.42, use a fresh output directory. Only the independent tests run.

    D=research/work-items/RE-001-node115-pretty-nullable-text
    (cd "$D" && sha256sum -c MANIFEST.sha256)
    python3 "$D/census.py" work/nullable-text-repro --build
    python3 "$D/register.py"
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

Initial generation adds --write to the census command and --register
to register.py before make catalogue.
