# RE-010 #3925 vaults — keyed indices through returning weight amounts

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 6f55a262713a9dc660ee432ffa18ac7beb432f5d.

## Evidence

Change types: non-ui

Proof of change: Previously the first two indices needed supplied hashes
and the amount caller took independent lookup and conversion callbacks.
IndexedAmounts in src/node115-vault-weight-update/amount.rs now takes
the two table views with individual seed pairs, both shared defaults
and the third context. It hashes exactly 20 bytes on multi-row paths,
forces each default after searching, uses the signed start for empty
base rows, reads held at key zero, then joins the third lookup, wide
conversion and returning overflow path. The probe supplies this as
the positive single-owner WeightChange callback.

Runtime logs: offline.log gives ELF VA bytes and complete FDEs of
0x44a9430, 0x4717440, 0x45927a0 and 0x3beb980. See sibling
address-probes for the four lookup bodies and extra-total for the
third context and math. This replay removes both raw probe hooks
from the latter harness and resolves the base slot 0x64e6d20 to
the real static loop in the same evaluator memory. The +72 start
and the held ring word are independent. The evaluator checks lookup
branch reachability and three initialization events in order. Rust
checks the shared defaults after return and compares amounts and
ordered overflow events. Two direct full hash returns pin the Rust
unit vectors. All data are synthetic and both index seeds are fixed.

Test results: 1280/1280 identical outputs per optimization level (0,3).
64 address variants, four pairs of lengths and five arithmetic tuples
exercise hits, misses, hash collisions, zero and single rows, both
third address forms, conversion overflow, unsigned and signed diagnostics.
Changing hash length, zeroing start and dropping held gave respectively
496, 480 and 384 differing outputs. tests.log records pinned sources,
versions and earlier replay summaries. No new dependencies or byte
placement candidates. The existing dependency bodies retain their
registry attribution. No masks or full-scope gate requested.

## Reproduce

From repo root at this increment, use the checked-in lock and rustc
edition 2021. The script also reruns the prior extra-total comparison.

```sh
export PYTHONPATH=tools
p=research/work-items/RE-001-node115-vault-weight-update
s=src/node115-vault-weight-update
for r in address-probes indexed-amount; do
  python3 -B $p/$r/replay.py | sed 's/ *$//' | diff - $p/$r/offline.log
  sha256sum -c $p/$r/MANIFEST.sha256
done
for r in third-default held-default base-default amount-sequence; do python3 -B $p/$r/replay.py; done
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
```

No captured execution or proof of synchronization, hash seed generation,
insertion or unwind. Synthetic tags force collisions for the query.
Only the selected payloads are meaningful. Rust projects the third
stores onto the relevant zero rows. Initialization, memcmp and returning
diagnostics remain modeled. The comparison starts at the amount helper,
excluding the outer weight logic. Next recover nonempty base conversion
for one row, including the caller's parameter-array bounds and cap.
