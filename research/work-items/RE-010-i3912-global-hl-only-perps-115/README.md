# RE-010 #3912 · Vote n updates hl_only_perps

Node #115 Linux x86-64
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 16fed025d63. The offline interpreter reads the ELF as data.
All state, votes and memory addresses in the fixtures are synthetic.

## Evidence

Change types: non-ui

Proof of change: [apply_global](../../../src/exchange/src/global_actions.rs)
previously returned Unsupported for n. The handler now edits the main
[DEX projection](../../../src/exchange/src/orchestrator.rs).
The disabler comparison was repeated before refreshing the shared file hash.

### Observations

Word 32 selects slot 12 in the [three tables](../RE-010-i3912-voteexec-dispatch/routes.tsv).
All three paths call 0x44d8a10 through slot 0x64e6b60.

| Executor | Entry | Limit | Collect | Apply |
| --- | --- | --- | --- | --- |
| 0x28cd7a0 | 0x28ced2e | 0x28ced3a | 0x28d2835 | 0x28d288a |
| 0x538cd30 | 0x538e2cb | 0x538e2d7 | 0x5391b78 | 0x5391bcc |
| 0x5397b50 | 0x53990eb | 0x53990f7 | 0x539c998 | 0x539c9ec |

0x28d283a passes Exchange +0x3ac0, index zero to 0x42017d0.
0x28d2873 adds 0x18 to that PerpDex pointer. The receiver's tree
is at +0x150 (0x44d8a96). The [named writer and constructor](../RE-007-i3920-perpdex-constructor/README.md)
identify this as funding_tracker.hl_only_perps. It is distinct from
[the set written by l](../RE-010-i3919-cap-markets-vote/README.md).
0x44d8b81 looks up the name via 0x421a8b0. The low bit at 0x44d8ba4
selects insertion or removal. Each iteration can write before the next lookup.

The [29 cases](oracle.tsv) give identical results for all three executors.
The initial universe is A through P then 50 copies of π. Signs enable
or disable a member. A star repeats a row and 100b and 101b stand for
the final market name and the same string with an extra ASCII byte.

- 10,000 repetitions pass. 10,001 give 0x158. The bound precedes
  duplicate collapse. A 101-byte name anywhere also rejects before writes.
- For +Z,+A, A is inserted before Z fails with 0x68. For +A,+0,
  the missing name 0 fails before A is inserted. In +A,+AZ,-B the first
  change survives and the last is skipped. The projection uses a sorted
  map with the last flag for each repeated name.
- Both insertion and removal are idempotent. Empty input preserves the set.

Test results: [the Rust replay](../../../src/exchange/tests/global_hl_only_perps_115.rs)
checks each status and final set after a wire round trip. 40 focused
exchange tests passed. Inverting the count branch changes the +A case.
Inverting the flag branch changes both +A and -B.

Runtime logs: [offline.log](offline.log) includes the replay hash, tests,
controls and disabler comparison. Repository verification is separately
blocked by a digest difference for evm-rpc handlers.rs.

### Scope

[replay.py](replay.py) reuses the cap vote rig with its allocator, copy,
panic and seed hooks. It models realloc, bcmp and memcmp and uses the
full synthetic heap for large counts. First probes reached the allocator
TLS read and the two external comparison calls. The original 1 MiB test
arena was too small for the 10,000-row case. No shared tools were edited.
The replay checks the two vectors, universe records, other DEX bytes and
live allocation set. Inputs use the ring representation. No native tree
input, corrupt state, unwind or missing main panic is modeled here.
The Rust error projection keeps the status without the owned name captured
in the table. No funding calculation, binary identity or gate claim.

## Replay from the repository root

```sh
p=research/work-items/RE-010-i3912-global-hl-only-perps-115
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --locked --offline --test global_hl_only_perps_115
python3 research/work-items/RE-012-i3927-node-disabler-votes/verify.py
```
