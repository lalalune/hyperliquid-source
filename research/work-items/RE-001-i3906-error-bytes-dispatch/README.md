# RE-001 · #3906 · Short Rust dispatch methods on node #115

Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registration baseline `f27064dc94ea7827721315bf51247dab2146fa0f`.

## Question and result

Which one- and three-byte copies from the [copy table](../RE-001-i11355-w14-copy-destination-table/README.md)
can be assigned a Rust method role from independent table evidence?
The original source-window name is a search lead. A single return instruction
fits both a static buffer destructor and an Error method. The three bytes
`31 c0 c3` fit two Error slots and the Bytes uniqueness predicate.

| Scope | FDEs | Bytes | Raw equal bytes |
| --- | ---: | ---: | ---: |
| All comparisons, including two neighboring descriptions | 242 | 565 | 553 |
| Already registered, rechecked only | 169 | 349 | 349 |
| New rust-core methods | 71 | 163 | 163 |
| New vendored descriptions | 2 | 53 | 41 |

All new windows are dependency comparisons. There is no first-party byte
credit, denominator change or full-scope gate claim. The first registration
attempt stopped on an overlap at 0x1425740. The [existing IDs](already.tsv)
exclude all 169 covered addresses from the shard. No earlier record is replaced.

## Observations

The pair table supplied 283 accepted leads with originals 0x14c58a0,
0x14cb8c0 or 0x146ad60. The input digest is checked by [compare.py](compare.py).
Of these, 240 have a supported role. Three others already had comparisons at
the baseline and 40 lack sufficient table evidence. [records.json](records.json)
preserves all 43 exclusions and their observed relative references. The two
new description methods come from the adjacent +64 slots.

- 140 Error tables have a matching Display supertrait table, including the
  drop pointer, size, alignment and formatter. Slot 7 matches the compiler's
  TypeId accessor outside its PC32 field. Its 16-byte referent is recorded
  separately. Slot 8 in 137 tables loads the same 40-byte description as
  the probe. The other three describe rustc-hex, chrono and a borrowed
  RocksDB message. Requiring the default description alone rejected seven
  otherwise valid methods. The [RocksDB packet](../RE-002-node115-rocksdb-error-description/README.md)
  independently checks the borrowed message.
- Rust's default source and cause methods share one compiler section at slots
  6 and 9. Twenty target FDEs occur in both positions. They count once each.
  The 71 new FDEs comprise 25 provide, 22 cause, 14 source and 10 shared bodies.
  This identifies a role and a compatible Rust implementation. It does not
  identify every concrete error type, its crate version or its TypeId.
- 55 static Bytes tables have both copy adapters at 0x161be20 and 0x161bd80.
  Each clone resolves its own table through the measured PC32 field.
  Slots 3 and 4 then identify 53 uniqueness checks and 55 destructors.
  The [bytes block](../RE-002-node115-bytes-block-link/README.md) independently
  covers the adapters. All 108 short methods were already registered.
- Every relative reference seen for an accepted short body must land in
  a supported slot. The 390 recorded slot observations cover 242 FDEs.
  The slot census uses R_X86_64_RELATIVE in .rela.dyn. Direct calls,
  other pointer encodings and whole-program dispatch remain open.

## Comparison and controls

[dispatch.rs](dispatch.rs) forces the compiler to emit the two tables.
[build.sh](build.sh) uses only local, SHA-256-pinned archives and the
existing licensed RocksDB 0.21.0 source extraction. It appends a public
trait coercion in the scratch copies of rustc-hex and chrono to emit their
otherwise missing description functions. No project source is patched by
the replay. Upstream licenses remain with their sources. The new probe
and comparison code are MIT.

[bodies.bin](bodies.bin) contains 61 bytes from the unmodified compiler
sections, shared by symbol. The 240 short comparisons use no masks.
At 0x14cad10 the two four-byte PC32 operands start at offsets 21 and 28.
At 0x14cb1b0 the single PC32 operand starts at offset 3. No operand is filled
from the target. All three resolved strings match the corresponding object
data. The only additional normalization is for the separately checked
neighbor methods (clone, description, TypeId), one measured disp32 each.

[offline.txt](offline.txt) retains compiler output, controls and tests.
The comparison rejected 553 individual non-field edits, three omitted fields,
three shifted strings and two edits per table. A second clean build reproduced
the complete comparison. Each wrong-slot substitution was rejected by the
test. The first counterexample and the subsequent controls cover the bounded
question. Unassigned pointer sites among the remaining 40 need independent
caller or table checks.

## Offline replay

Use Python 3.14, GNU binutils, rustc 1.95.0 and the cached bytes 1.11.1,
chrono 0.4.41, num-traits 0.2.19 and rustc-hex 2.1.0 archives. From the
repository root run the following commands with fresh scratch directories.
The node and visor are never executed.

```bash
set -eu
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools
p=research/work-items/RE-001-i3906-error-bytes-dispatch
for d in work/dispatch-check-{a,b}; do
    bash "$p/build.sh" "$d"
    python3 "$p/compare.py" "$d"
done
python3 tests/test_foundation_short_dispatch_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The initial registration used `python3 "$p/compare.py" "$d" --register`
on the unregistered baseline with this packet's inputs. It refuses duplicate
shards or overlap. The default replay is read-only.
