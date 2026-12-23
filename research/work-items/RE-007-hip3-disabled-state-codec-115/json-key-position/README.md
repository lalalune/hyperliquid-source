# RE-010 #3920 HIP-3 JSON key error positions

Component dex-registry, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f770cb15402989a6460567fff0f2355c3c1aecf6 returned a suffix and
unpositioned key errors. The accompanying independent Rust adds an
absolute cursor and positioned failures, preserving positioned decoder boxes.

## Reproduce

From repository root with Python 3.12, Capstone 5.0.7 and Rust 1.95.0,
using the existing lockfile and the adjacent json-key-cursor replay

```sh
d=src/node115-hip3-disabled-state-codec
p=research/work-items/RE-007-hip3-disabled-state-codec-115/json-key-position
cargo test --offline --locked --manifest-path $d/Cargo.toml
cargo clippy --offline --locked --manifest-path $d/Cargo.toml -- -D warnings
rustfmt --edition 2021 --check $d/src/lib.rs $d/tests/position.rs $p/probe.rs
python3 $p/replay.py | cmp - $p/offline.txt
```

## Evidence

Change types: non-ui

Test results: focused tests, Clippy, formatting and two replays passed.
Shared make catalogue-check failed at tools/byte_progress.py:390
(Comparison evidence must be hash-pinned). No shared registry edits.

Proof of change: in the ELF VA FDEs at 0x1df0260 and 0x3f7d8b0,
+0x10d reaches 0x1d75420 or 0x3ef1a90. Each increments and clamps the
index before calling 0x5c56920. At +0x17a the other path calls
0x2cf8390 or 0x4671240. Nonzero +24 returns the incoming pointer.
Zero passes the payload to 0x1d77b20 or 0x3ef3450 using the current
index. Both paths to the constructor use slot 0x64e0b08. Its destination
0x5c54800 moves 24 payload bytes and two words into a 40-byte allocation.
Both normal replacement and cleanup in the repair functions pass the
old pointer and size 40 to slot 0x64df4a0, interpreted as release.

Runtime logs: offline.txt contains complete selected FDE disassembly,
slots and model comparisons. Only independent Rust probes execute.

## Implementation and comparison

The static model uses the earlier checked status and cursor vectors,
four document prefixes and optional nonzero decoder lines. It interprets
the indirect calls at 0x5c5694c and 0x5c5698e as last LF search and LF
count per the registered serde_json position helper. The returned pair
is count plus one and distance from just after the last LF. Rust scans
forward. All 2116 cases matched at opt levels 0 and 3. Removing lookahead,
using CR, or ignoring the prior line breaks 2008, 1028 and 12 cases.
Rust tests additionally check allocation identity and payload lifetime.

## Results and limitations

No masks, compiled identity claim, new registration or gate. The decoder
is still a quote-delimited test callback. Native payload ABI, allocator,
unwind behavior and runtime search dispatch are outside the comparison.
Next examine string termination and control bytes at 0x5c56b60.
