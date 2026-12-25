# RE-010 #3924 claimRewards account update

Component action-dispatch, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. The prior writer stopped at
the vector of pairs. Independent Rust in src/node115-claim-rewards/lib.rs
now updates the selected signed account word for one such pair. The caller
supplies the word, name and post-balance mark. These names are inferences.

## Reproduce

From repo root on Linux x86-64 with rustc 1.95.0, Python 3.12.3 and
Capstone 5.0.7, run the following offline. Only the reconstructed Rust runs.

```sh
s=src/node115-claim-rewards
base=research/work-items/RE-010-node115-claim-rewards-source
p=$base/account-credit
python3 -B "$base/verify.py" | diff "$base/verification.json" -
python3 -B "$p/replay.py" | diff "$p/static.log" -
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
cargo test --offline --locked --release --manifest-path "$s/Cargo.toml"
sha256sum -c "$base/MANIFEST.sha256"
```

## Evidence

static.log records linked VAs, both actual FDE hashes, raw selected
instructions and relative call resolutions. Calls at 0x550b25c and
0x55fb3e7 converge on 0x54e3030. After 0x54e325e, key zero takes
the reciprocal divide by 100 at 0x54e32c0 even for the largest amount.
Other keys with zero mark skip conversion. ECX zero at 0x54e328f skips
rounding up in 0x434f790. Bytes +0x49 minus +0x48 at stride 344 select
the checked scale. Both products are wide. The quotient needs a zero
high word and a low word strictly below 0x28f5c28f5c28f5c. Failure
selects zero before capping. Only key 1 or the exact four bytes at
0x459f10 bypass the cap on this route. At 0x54e3401 the high product
shift divides each value by 10000 separately. The signed overflow arm
0x54e35c1 calls the recorder then selects signed MAX before rejoining
the +16 store. A valid accepted quotient cannot have its sign bit set.

## Implementation and comparison

The existing no_std crate and lockfile suffice. replay.py compares an
optimized build against Python integers using extracted reciprocal
multipliers, literal and limits. All 3948 cases matched. Changing the
exclusive limit to inclusive distinguishes 184 cases and lowercasing
the exemption distinguishes 36. An initial generator tried to feed
100 times the upper threshold plus one unit of quotient into a u64.
The retained generator factors this as amount times mark 100.
The integration test checks two fractional contributions, a skipped
row and repeat rejection. Local faults replace metadata panic edges.

## Results and limitations

Static arithmetic projection only. No masks, native execution, compiler
byte comparison, physical map lookup, mark derivation, balance mutation,
diagnostic effects, unwind or whole ELF closure. No new window or gate.
Next trace the event quantity from the original pair after this store.
