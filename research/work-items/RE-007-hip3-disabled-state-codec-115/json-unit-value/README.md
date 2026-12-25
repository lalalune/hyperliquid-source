# RE-010 #3920 HIP-3 disabled-state unit payload

dex-registry, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b1887f41e21dda083e35ec7e7168c603d429074a plus accompanying
lib.rs and tests/unit.rs. Change types: non-ui.

## Reproduce from root

    c=src/node115-hip3-disabled-state-codec
    p=research/work-items/RE-007-hip3-disabled-state-codec-115/json-unit-value
    cargo test --locked --offline --manifest-path $c/Cargo.toml
    cargo clippy --locked --offline --manifest-path $c/Cargo.toml -- -D warnings
    rustfmt --edition 2021 --check $c/src/lib.rs $c/tests/unit.rs $p/probe.rs
    python3 $p/replay.py | cmp - $p/offline.txt

Python 3.12, Capstone 5.0.7 and Rust 1.95.0. Replay at this revision
for the logged source hash. Only independent Rust probes execute.

## Observations and inference

Runtime logs: offline.txt gives complete ELF VA FDE bytes and disassembly.
The calls at 0x2bc4572 and 0x44a0f8a select the previously traced key
readers. Both signed relative tables dispatch tags 0 through 3 to calls
of 0x1e3e7c0..0x1e3e8ea or 0x3fd2750..0x3fd287a respectively.
Marker 4 bypasses them. Reader +0x28 advances for whitespace, n and
each available continuation before comparison. Truncation selects 5,
a wrong continuation selects 9, success clears eax. Other initial bytes
transfer to the type diagnostic at +0x107 with no literal consumption.

Proof of change: the base decoder stopped at the colon. read_json_unit
now consumes the payload up to the next token or diagnostic handoff.
The static oracle extracts literal, mask, syntax codes and checks cursor
stores and branch targets. Probe -1 denotes the type handoff only.

## Results and limits

Test results: 18 Rust tests, Clippy and formatting passed. Two identical
logs, 1287/1287 cursor and outcome matches per FDE at opt 0 and 3.
All byte substitutions at four positions and before the literal, prefixes
and mixed whitespace. Removing tab, changing the last letter and failing
to consume a mismatch broke 4, 11 and 766 cases per copy. No masks,
compiled identity, native error allocation, diagnostic internals or
unwind claim. Already catalogued windows. No registration or gate.
Next join the key, payload, depth restoration and closing brace.
