# RE-011 #3918 warm SSTORE checkpoint undo

Linux x86-64 evm, base 853bce259087af3f05931eb596740c5093b72fc5, node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent Rust semantics for the two entries produced by src/node115-sstore-warm.
Static ELF reads and synthetic Rust tests only.

## Reproduce

From root with rustc 1.95.0 (59807616e), Python 3.12.3 and Capstone 5.0.7

```sh
d=research/work-items/RE-011-node115-sstore-warm-source
p=$d/checkpoint-undo
c=src/node115-sstore-warm
python3 $p/trace.py | diff - $p/trace.log
python3 $d/verify.py
python3 $d/reference.py
cargo test --offline --locked --manifest-path $c/Cargo.toml
cargo test --offline --locked --release --manifest-path $c/Cargo.toml
cargo clippy --offline --locked --all-targets --manifest-path $c/Cargo.toml -- -D warnings
cargo fmt --manifest-path $c/Cargo.toml -- --check
sha256sum -c $d/MANIFEST.sha256
sha256sum -c $p/MANIFEST.sha256
```

## Evidence

trace.log contains FDE extents, SHA-256 and selected instruction bytes decoded
from each FDE start (ELF VAs). At 0x2977ac3 and 0x2977c1e the host emits
tags 2 and 8. Checkpoint 0x2971136 compares saved and current lengths unsigned,
skips if saved >= current and otherwise shortens before walking backwards
in 88-byte steps. 0x29711f7 calls via the relative relocation at 0x64e6d68
to 0x5be3400 with CL set by spec >= 3. Signed table entries relative to
0x942248 select 0x5be358e and 0x5be3915. Tag 2 skips lookup if CL and the
20 address bytes equal 19 zeros followed by 03 (last dword XOR 0x03000000
in little endian). Otherwise the lookup at 0x5be35c2 precedes AND 0xfb.
Tag 8 consumes address +1 and key +24, calls 0x5be2230 then 0x5be2350,
and copies both halves at entry +56/+72 to slot +32/+48, leaving original
and metadata intact. These are the previous value and current slot under
the parent packet layout. See RE-011-node115-journal-checkpoint-revert and
RE-002-node115-revm-journal-entry-revert for prior dependency comparisons.

## Implementation and comparison

Before adding Host::revert_storage the new cargo test --offline --locked
--manifest-path src/node115-sstore-warm/Cargo.toml --test undo failed E0599
(before.log). offline.log records 5 existing and 2 new tests passing per
profile. A real Rust execute call with fixed cost 1, reset 10 and gas 1
leaves both entries before failure. Two nested writes to the same key
distinguish reverse from forward undo. Tests cover equal and oversized
marks and 60 address/spec combinations. Seven in-memory corruptions rejected
in trace.log. Base make catalogue-check reported stale shared byte coverage
(catalogue.log). No registry or generated edits.

## Results and limitations

Storage suffix replay assumes resident lookups in the same transaction.
Rust drain models valid entries only. Other variants, native panic handling,
logs, depth, caller decision to revert and interpreter gas recovery remain
outside this method. No compiled Rust identity comparison, masks, registration
or gate requested. Next trace a caller's status branch into checkpoint undo.
