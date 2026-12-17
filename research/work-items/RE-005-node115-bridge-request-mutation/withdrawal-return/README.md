# RE-005 #3917 bridge withdrawal normal return

Before, lookup stopped at the handoff. WithdrawalHandoff::finish now consumes
an initialized synthetic 96-byte result of 0x368c5b0. Two tests cover the
absent sentinel and its 64 single-bit neighbors, callback gating and untouched
output bytes. The adjacent fresh-withdrawal-lookup packet grounds the key.

## Observations and inference

0x368d2b1 copies six lanes. In the 0x3f0eb10 FDE the first qword equal to
2^63+1 yields qword zero and skips the rest. Otherwise the normal path
preserves two lanes of the RDX key and the last two helper lanes across
cleanup, storing them at +8 and +40 after tag space, with tag one.
The caller tests only the low dword at 0x44d7dfa. Zero skips straight to
flag zero. One supplies copies of that key to owner+128, +184 and +416
in order, with conditional 0x3935fe0 calls after the first two. It copies
the other lanes to output[3..35] and sets flag one. Both paths store
0x1a2. The replay traces normal vector transfers assuming callees respect
the observed result storage and saved registers. Eight byte edits are rejected.

The option interpretation and logical key omit padding. A single callback
represents all followups. Helper production, cleanup, unwind, and state
effects remain unresolved. Next trace the +416 write at 0x3ce0ac0.

## Reproduce

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 83d33282b0a6f1b550eb921ddd9a229e45bc0878. From repository root run

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-return/replay.py
cargo test --locked --offline --manifest-path src/bridge/Cargo.toml -- --test-threads=1
cargo test --locked --offline --manifest-path src/bridge/Cargo.toml --release -- --test-threads=1
(cd research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-return && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Test results: Both profiles passed with src/bridge/Cargo.lock. See offline.log
  for versions, selected ELF VAs (.text offset VA minus 4096), readelf FDEs,
  raw bytes, Capstone instructions and negative controls.
- Runtime logs: offline.log contains only static replay and reconstructed Rust tests.
- Proof of change: src/bridge/src/state.rs and src/bridge/tests/withdrawal_return.rs implement and test the bounded behavior above.
  No compiled identity, masks, registry or gate claim. No captured execution.
