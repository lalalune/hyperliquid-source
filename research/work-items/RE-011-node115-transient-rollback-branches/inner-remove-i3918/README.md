# RE-011 #3918 · tag 10 inner removal

Linux x86-64 evm, node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c. MIT independent wrapper.
The parent packet modeled a known slot and logical map. This adds the
actual prehashed lookup, erase and return pair in an isolated Rust crate
so downstream logical-model lockfiles remain valid. The licensed dependency
versions follow the RE-002 wave 3 revm41 lock and hashbrown context link.
They are candidate versions, with exact package checksums in Cargo.lock.

## Reproduce

From repository root with rustc 1.95.0 on Linux x86-64, GNU binutils and
Python 3 without optimization, after fetching locked crates if needed:

```sh
mkdir -p work
s=src/node115-transient-rollback-branches/physical
d=research/work-items/RE-011-node115-transient-rollback-branches/inner-remove-i3918
cargo fmt --manifest-path "$s/Cargo.toml" -- --check
cargo clippy --offline --locked --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
cargo test --offline --locked --manifest-path "$s/Cargo.toml" --release
python3 "$d/replay.py"
```

## Evidence

Change types: non-ui

Test results: fmt, clippy and both profiles passed. The test supplies
256 different one-bit key changes with the same hash, a wrong fingerprint,
a hit and two misses. Only independent source runs.

Proof of change: offline.log records two fresh release object builds,
full disassembly, FDE, direct calls and raw symbol bytes. At ELF VAs
0x5be3a0c → 0x5be3340 and 0x5be33ca → 0x5be1140 the zero-old path
reaches the prehashed helper. The caller uses the returned tag and
value at stack +40/+56 (0x5be33cf..0x5be33e7). The helper takes
hash in rdx, key in rcx and table in rsi. It filters by hash >> 57,
checks both halves of the key before checking group emptiness, advances
by 16 then 32 etc., and addresses 64-byte records backwards from controls.
A hit writes tag 1 plus all 64 bytes at output +8. A miss writes only tag 0.

Runtime logs: [raw offline results](offline.log). No captured execution.

## Implementation and comparison

Controller proposal for evm, dependency hashbrown 0.17.2, complete FDE
[0x5be1140,0x5be129c), file offset VA minus 0x1000. Previously unregistered.
One raw-equal body, 348/348 bytes, zero masks, relocations, calls or external
data references. Both digests
`1983d812acbbf699b66095f36641458c32480142b4731f055eaa89eb0550185d`.
Each run rejects a bit flip at every position and both extent changes.
The first release hex line following the digest is the compiled source body.

## Results and limitations

Names and type identity remain inferred. This comparison starts after
address selection and hashing. It establishes neither the caller build
nor integrated state, allocation or whole-ELF identity. No gate requested.
Next compare the nonzero restore helper at 0x5be1fd0.
