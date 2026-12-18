# RE-001 #3929 — XX signature tracker name

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 1ad0eb1033. One residual-ledger-s3 row with empty attribution.
Foundation research allocation, dependency vendored-crates.

## Observations

The .text FDE spans 4732eb0..4733001, exclusive end, in ELF VA hex.
Caller 46b9320..46bae39 selects XX at 7da332 (load at 46b9563),
passes length two and field count three to 4593400, loads ESI from
RBX+38 and calls 4732eb0 at 46b95b2. The next two fields q and i go
to 4734230. This agrees with the open shared row in
RE-001-node115-evm-broadcaster/inventory.tsv.

The writer passes n at 7da15a to 4713ba0. After the opening quote it
zero-extends BL, loads an indexed pointer from 64944a0 and passes one
byte to 46708b0. The slots have R_X86_64_RELATIVE relocations.

| Index | Slot | Addend | Byte |
| --- | --- | --- | --- |
| 0 | 64944a0 | 7da15d | d |
| 1 | 64944a8 | 7da15f | v |
| 2 | 64944b0 | 7d9f89 | l |
| 3 | 64944b8 | 7d9f99 | a |

Both unreachable branches reference 7db8e6. Locations 6494348 and
6493ad0 match serde_json/src/ser.rs 747:42 and 664:42, the raw-value
branches in SerializeStructVariant::serialize_field and
SerializeMap::serialize_value. These observations support a vendored
pretty JSON monomorphization for the field. The tag order agrees with
SignatureTrackerName in src/node115-alt-trading-action-serialize/src/vote_global.rs.
The original nominal type and implementation of tag selection are inferred.

## Independent comparison

The probe uses Compound and PrettyFormatter. A derived enum gave 553
bytes. Eager selection gave 349 with a relative table, or 346 with an
exposed absolute table, both loading before the opening quote. The
independent probe exposes its immutable table to preserve pointer
identity and defers lookup until the formatter has written the quote.
specialize() applies inline attributes and adds a lazy string method
to temporary copies of serde_core 1.0.229 and serde_json 1.0.154. Its
default implementation forwards to serialize_str. Its pretty JSON
implementation uses src/deferred.rs and the existing escape helper.
Forcing that helper wrapper to inline always gave 340 bytes with writer
reloads. The measured profile uses ordinary inline on deferred, release
ThinLTO, checked overflow, one unit and the existing jem_abi probe.
This experiment establishes compiled behavior for this field and
writer. It does not establish that the target used this extension.
The probe discards the result on the infallible Vec path. Invalid
discriminants and other writers are outside the comparison.

Both clean builds give 285/337 raw and 285/285 stable bytes. Only
13 compiler PC32, PLT32 and GOTPCREL fields of four bytes with addend
-4 are excluded. bodies.bin is unlinked compiler output. census.json
retains target hex, raw differences, bindings, and matching CIE and
CFA programs without LSDA. Each object R_X86_64_64 tag relocation is
checked through to the corresponding target byte. Swapping d and v
fails. Every stable byte mutation fails, each displacement mutation
changes its checked destination, and shortening the frame fails.
Rust controls cover all four tags followed by another field and compare
deferred and ordinary serialization on empty, ASCII, UTF-8 and escaped
strings.

Only the field is registered, relocation-qualified. The escape helper
also qualifies locally. Key and reserve differ (517 vs 520 and 127 vs
142). Caller, transitive code and data, vtables, final link placement,
whole-ELF unwind and identity remain open. Next examine the two
477-byte MessagePack writers at 4d764f0 and 4d77290.

## Reproduce

Use a fresh directory on x86_64-unknown-linux-gnu with rustc 1.95.0
59807616e, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7 and GNU c++filt
2.42. Only the independent tests run.

    D=research/work-items/RE-001-node115-pretty-tracker-name
    (cd "$D" && sha256sum -c MANIFEST.sha256)
    python3 "$D/census.py" work/tracker-name-repro --build
    python3 "$D/register.py"
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

Initial generation adds --write to the census command and --register
to register.py before make catalogue.
