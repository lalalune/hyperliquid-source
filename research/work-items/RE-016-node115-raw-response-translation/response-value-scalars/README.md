# RE-011 #3922 • forwarded response scalar values

Base 81c45f941588fdec48e4197db30a525e34ab986a stopped at the colon.
The new value.rs continues from that cursor in src/node115-raw-response-translation.
Component evm-rpc. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Reproduce

From repository root with logged Python, Capstone and Rust versions.
Only rebuilt code runs. No captured executable or network access.

```sh
s=src/node115-raw-response-translation
python3 -uB research/work-items/RE-016-node115-raw-response-translation/response-value-scalars/check.py
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
cargo clippy --offline --locked --all-targets --manifest-path $s/Cargo.toml -- -D warnings
sha256sum artifacts/node/115/hl-node $s/{lib.rs,member.rs,value.rs,Cargo.lock}
```

## Evidence

Change types: non-ui

Proof of change: Indexed ELF VA 0x17072d2 calls 0x17061f0 and checks tag 22.
After whitespace, the signed offsets at 0x47e35c select false, null, true,
array and map. Literal tails compare after storing the advanced cursor.
Mismatch takes 0x1706d5c (9), exhaustion takes 0x1706975 (5), both through
0x17009c0. Invalid starters take 0x1706d71 (10) without advancing.
At 0x1706d0f the boolean tag is zero and the payload is byte one.
Null uses 18. The string arm at 0x17068d8 resolves through RELATIVE
0x64e08f8 to byte scanner 0x5c56b60. Tags 13 and 12 correspond to borrowed
and copied storage, modeled with Cow. Minus advances before 0x1700040
with flag zero. A digit remains unread with flag one.

Runtime logs: offline.log includes selected raw instructions, full FDE hashes,
dispatch bytes, scanner check, rebuilt probe, tests and source hashes.
The static oracle takes suffixes and branches from target instructions.
It covers all first bytes and EOF after three pads, every replacement at
each literal suffix byte, truncations, raw high bytes and Unicode escapes.

Test results: 8,950 comparisons with zero differences. Mutating mismatch
code, ownership and null tag changes 7,650, 225 and 9 outcomes respectively.
14 tests passed per profile and Clippy passed.

## Limits

This compares logical fields only. No native layout reproduction, compiled
byte comparison, masks, helper closure or gate requested. Error formatting,
allocation failure, numbers and containers remain outside this read.
Next trace object collection including duplicate keys and nested closes.
