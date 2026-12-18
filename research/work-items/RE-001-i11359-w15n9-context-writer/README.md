# RE-001 / #11359 / #3929: full binary Context writer

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: block execution/state metadata serialization. Independent MIT Rust
candidate, confined to this new packet. `records.json` pins the source base.
No progress or coverage credit requested; no shared files changed.

## Bounded result

The previously unregistered complete function `0x276a2d0..0x276a739`
serializes the 13-field execution Context, including its nested two-field
hardfork value. This differs from the worker's earlier six-field publication
metadata serializer at `0x2774150`, range iterators, and newtype CFG work.
The full main FDE has no outgoing branch except calls and its return paths.
A complete independently authored Rust candidate now implements its ordered
helper contract, including every normal helper-error exit.

The current registry and every referenced shard had no record at `0x276a2d0`.
The existing text Context writer at `0x276a740` and input projections already
establish related field names; those findings are credited, not claimed anew.
The new work binds the complete binary writer and nested framing, its input
lanes, primitive-versus-compound error propagation, and failure ordering to a
tested Rust candidate. Previously registered helpers are preserved in the
precise `existing-helpers.json` subset. Pending work absent from this snapshot
cannot be excluded.

Fresh compilation is **unmatched**: the complete candidate FUNC is 1,447 bytes,
versus the 1,129-byte native function. `comparison.json` retains the raw candidate
body and both digests. No bytes are masked, placed, padded or transplanted.
The callback interface and Rust Result error layout differ from the native ABI.
This is a helper-contract reconstruction, not native differential execution,
compiled parity, a recovered decoder, or full serializer dependency closure.

## Native observations

All coordinates are linked ELF virtual addresses with exclusive ends.
The caller `0x2a8b860..0x2a8bbb1` emits key `ctx` at `0x604fb8`, then
calls this writer at `0x2a8b8ff`, passing its input base unchanged. The
caller is contextual only; no enclosing checkpoint operation is reconstructed.
`records.json` contains the caller and twelve main/helper bodies, exact
instruction bytes, CIE/FDE records, literals and call edge. `native.txt` is
the complete main GNU disassembly. The replay independently decodes it with
Capstone and verifies branch boundaries.

With serializer byte +11 zero, the function starts an array of 13; with
nonzero, it starts a map of 13. The nested hardfork value uses count 2.
The candidate admits only valid Boolean named-mode values, because native
key paths mix exact-one and nonzero tests. It assumes the mode is stable
through helper calls.

| Outer order | Field | Input offset | Value contract |
| --- | --- | --- | --- |
| 1 | hardfork_height | +0x10 | u64 |
| 2 | hardfork | +0x18, +0x20 | nested version then round, both u64 |
| 3 | height | +0x28 | u64 |
| 4 | tx_index | tag +0, payload +8 | exact tag 1 emits u64; otherwise nil |
| 5 | round | +0x30 | u64, independent of hardfork.round |
| 6 | time | +0x60 | opaque 12-byte timestamp passed to formatter |
| 7 | prev_time | +0x6c | separate opaque 12-byte timestamp |
| 8 | next_oid | +0x38 | u64 |
| 9 | next_lid | +0x40 | u64 |
| 10 | next_twap_id | +0x48 | u64 |
| 11 | system_nonce | +0x50 | u64 |
| 12 | use_system_nonce | dword +0x78 | Boolean helper, valid inputs 0/1 |
| 13 | mac | +0x58 | u64; abbreviation not expanded |

Map/array helpers are `0x25e7670`/`0x25e7940`, key helper is `0x25e8750`,
and u64 helper is `0x25e9c70`. The optional nil arm uses `0x226a420`.
Both clocks use `0x282f170`, which writes a conditional key then passes a
borrowed value through `0x227e960`; timestamp rendering is an external
boundary. The final scalar wrappers are `0x282f940`, `0x282efd0`, and
`0x282fb40`; the Boolean wrapper at `0x282f2d0` forms marker 0xc2/0xc3 for
valid inputs. Names and offsets are observations. Context ownership follows
from the `ctx` caller, fields, and neighboring established text projection.

Primitive helpers return success tag 2; failures are wrapped under
0x8000000000000000 with the two returned words. Compound helpers return
success tag 0x8000000000000004 and forward errors. Every failed operation
exits before later fields. The candidate preserves an opaque error token
and emitted-prefix ordering with Result; it does not reproduce native
error bytes, partial writes inside helpers, allocator failure, or unwinding.

## Rust implementation and controls

`candidate.rs` has no external dependencies or fabricated Cargo graph.
Its 128-byte repr(C) input is an independent byte-lane model, not proof of
the native type's total size, padding validity, or declaration. No unsafe
Rust enum values are constructed. Raw transaction tags 0, 1, 2 and u32::MAX
exercise the native exact-one predicate; valid native Option inputs remain
0/1. The use_system_nonce and serializer-mode contract is restricted to 0/1.
Helpers must not mutate the supplied Context or mode.

Three Rust tests check every input offset, 160 complete named/tuple traces,
3,760 injected callback failures, unsigned wire width boundaries from zero
to u64::MAX, absent versus present-zero transaction index, and independent
round/clock lanes. The concrete MessagePack test sink supplies strings A/B
for the two opaque clocks solely as test adapters. It is not a native time
formatter. Static instructions provide the expected trace; no runtime oracle
or all-input proof is claimed.

Four fresh compiled mutants change outer arity, the exact-one option test,
the hardfork-round lane, and the previous-time lane. All must fail tests.
The replay also rejects 29 changed instruction operands after bypassing
image/body digest guards. These latter controls validate evidence pins,
not runtime behavior. Python -O leaves all replay checks enabled.

During validation, rustfmt made an option-test anchor also match the test
oracle. Replay correctly stopped with `ValueError: mutation anchor` before
mutation execution. Restricting mutations to the implementation before
`#[cfg(test)]` fixed the anchor; no control was disabled or oracle changed.

## Reproduce

From repository root, with the pinned artifact materialized:

```sh
python3 research/work-items/RE-001-i11359-w15n9-context-writer/replay.py
python3 -O research/work-items/RE-001-i11359-w15n9-context-writer/replay.py
python3 research/work-items/RE-001-i11359-w15n9-context-writer/isolate.py
(cd research/work-items/RE-001-i11359-w15n9-context-writer && sha256sum -c MANIFEST.sha256)
```

Requires installed Rust 1.95.0, Python, Capstone and pyelftools; versions are
in `tools.log`. The replay uses no registry, historical Git objects, mutable
crate hashes, services, networking, or target execution. It creates and
removes temporary outputs under this packet. Only independently compiled
Rust tests execute. Optional `--record` refreshes the comparison record;
default replay compares fresh FUNC bytes to the retained result.

`isolate.py` copies only this packet and the target into two different
absolute repository paths, checks copied files with Python SHA-256, runs
normal fresh compilation and tests under Python -O, and checks for input
drift afterward. `isolation.log` retains both runs; both candidate bodies
agree exactly without whole-object hashes or source-path normalization.

## Validation and remaining gaps

`replay.log`, `optimized-python.log`, `isolation.log`, `reproduce.log`, and
`repository-checks.log` retain results. `make doctor` reports analysis ready
but exact rebuild not ready. `make reproduce` passes. The existing repository
verification failure is a packet digest mismatch for
`../../../src/node115-base/src/l1_map.rs`; it is outside this packet and is
left untouched. Full unsharded tests were not run per the assignment.

No complete checkpoint, root computation, block operation, consensus signing,
networking or node-equivalence claim follows. Next work: reproduce the native
primitive/compound error ABI and clock formatter closure to replace the
callback boundary, then compare the whole compiled function again.

Final `make catalogue-check` also fails on existing shared evidence:
`Byte evidence digest changed: research/work-items/RE-004-i3908-a-perp-amounts/records.json`.
No catalogue input or prior packet was modified. Final packet manifest and
staged diff checks pass; these do not override either repository-wide failure.

The first staged diff check caught objdump trailing whitespace; stripping
line-end whitespace fixed it without changing instruction bytes.
