# RE-001 Lazy L1Map values at eight call sites

Foundation #3906, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which calls build a value on a vacant entry, and which arguments do they consume?
The [comparison](comparison.json) records complete target FDEs, compiler FUNC
hashes, displacement fields, neighboring lookup calls, and decoded caller slices.
All addresses below are ELF virtual addresses in hex.

| Entry::or_insert_with | Bytes equal before relocation | Caller + call offsets (decimal) | Lookup | Constructor | Tree / deque |
| --- | ---: | --- | --- | --- | --- |
| 24226c0 | 259/279 | 2c7fd80 +675 | 2db67b0 | 2c65980 | 26dd760 / 24bfa00 |
| 4da4790 | 259/279 | 514d080 +709 | 4dcdbd0 | 55e4ad0 | 51f4880 / 57eb220 |
| 2422930 | 242/263 | 2d33e50 +991, +2052 | 2db7040 | slot 64e4e90 | 26da400 / 24bfb10 |
| 4da5330 | 241/263 | 5a1a490 and 5a1b0a0, each +991, +2052 | 4dc3590 | slot 64e4e90 | 51f11c0 / 57ef0c0 |

## Observations

Each parent calls the lookup and passes a second pointer to three words.
The next value read uses the pointer returned in RAX. A tag of one takes
the occupied branch before any constructor input is read. Both entry
paths return a mutable slot. The tree branch indexes eight-byte values
from offset 96. The queue uses a 16-byte stride and value offset eight.

* At +99 in both 279-byte bodies the direct call gets the first word,
  a stack copy of 20 bytes from the second pointer, a word loaded through
  the third pointer, and ECX = 1. Both callees read the first 16 bytes
  and the four bytes at offset 16 separately.
* At +80 in both 263-byte bodies the indirect call passes the first word
  plus 128, a word loaded through the second pointer, and the third word
  by value. The dynamic relative relocation resolves to 3c11570. That
  function compares RSI to the count at RDI + 32 before indexing rows
  with stride 32 through the pointer at RDI + 24.
* Bounds failure uses `Out of bounds access`, a Location for
  `base/src/l1_map/entry.rs:64:17` and slot 64df770 resolving to
  1680bd0. The compiler emits `src/l1_map.rs:165:63` in this tree.

## Inference and limits

The [integrated method](../../../src/node115-base/src/l1_map.rs) with
a pair of u64 layout witnesses and two by-value closures explains all
four bodies. [Roots](roots.rs) and [provider](provider.rs) preserve the
direct and cross-crate Rust calling conventions. The provider callbacks
stand in for unknown computation. Neither their layouts nor nominal
key, value or flag types are established.

Of 1,084 first-party bytes, 1,001 agree before relocation. All 988 bytes
outside 24 four-byte compiler relocation fields agree. The verifier checks
the six decoded operands per function separately against observed targets.
These bindings are target observations and yield no unmasked placement
claim. The 263-byte tree and 271-byte deque destinations have separate
rust-alloc comparisons. This small build emits 2,717 and 290 bytes for
those helpers. Lookup 2db7040 has 985 bytes versus 995 at 4dc3590.
No callers, lookup bodies, constructors, helpers, data, or unwind
records receive new credit. Full Foundation identity remains open.

Removing both inline annotations produces 279 and 266 bytes. The
279-byte function first disagrees outside relocations at +70. The
[offline log](offline.log) records that rejection, two object replays,
one bit flipped separately at each of 1,084 offsets, and [Rust tests](../../../src/node115-base/tests/map_lazy_values.rs)
for hits, misses, unwinding, queue wrapping and invalid occupied indexes.
These tests execute reconstructed code only.

## Reproduction

Use Linux x86-64, Rust 1.95.0, Python and Capstone 5.0.7. The independent
Rust witnesses and tests are MIT. The Rust sysroot retains its upstream
license. Run from the repository root.

```sh
p=research/work-items/RE-001-node115-l1map-lazy-constructors
out=$PWD/work/lazy-constructors
bash "$p/build.sh" "$out"
python3 "$p/verify.py" "$out/lazy.o"
CARGO_TARGET_DIR="$out/target" cargo +1.95.0 test --release -j2 --offline --locked \
  --manifest-path src/node115-base/Cargo.toml
mkdir -p "$out/negative"
cp "$p/build.sh" "$p/provider.rs" "$out/negative/"
sed '/^    #\[inline(always)\]/d' "$p/roots.rs" > "$out/negative/roots.rs"
bash "$out/negative/build.sh" "$out/control"
if python3 "$p/verify.py" "$out/control/lazy.o" >"$out/control.log" 2>&1; then exit 1; fi
grep 'ValueError: method mismatch' "$out/control.log"
```

## Replay constraints on integration

At 1fa8693c2 the locked build stopped before the map object compiled.
The latency projection dependency added by 41190e80a requires two
local packages absent from the Foundation lock. Offline Cargo metadata
added the checkpoint clock text and vendored zmij paths. The second
build produced the same bytes, fields and edge records. Only Rust
symbol disambiguators changed. Both full suffixes are in the log.
The replay compares the method name prefix and checks the complete
object code and operands independently of the suffix.

The same base contained 5,339 first-party comparison rows, 1,864,850
bytes. Two existing bridge records followed the Wave 20 suffix and
were absent from the count checks. This blocked the required registry
order and first-party checks for the four new records. Preserve each
prior record unchanged, keep Wave 20 last and count the two baseline
records separately. Only the four lazy methods are new here.
