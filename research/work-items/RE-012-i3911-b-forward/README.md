# RE-012 · Issue #3911 · Synchronous forwarding at 0x5a35480

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry and source baseline `a72de45ed1992c5e074e835edd37db9dd7427f49`.
The [mapped inventory](../RE-012-node115-transport-mapped-inventory/README.md)
calls this a channel poll. The [publication study](../RE-017-node115-replay-queue-publish/README.md)
follows one send. This packet resolves when the second send happens
and what survives either rejection. All coordinates are ELF virtual addresses.

## Closure, ownership and branches

The slot at `0x64b8e10` leads to the 2,760-byte FDE ending at
`0x5a35f48`. Its three preceding words identify a destructor
(`0x5a5ba50`), size 152 and alignment 8. Normal termination calls
that destructor at `0x5a35dbe`. The two probes of `0x5818e00`
straddle waker registration through `0x64e0518`. A successful
probe subtracts two from the permit word at +0x1c0. After dropping
the waker, the terminal tag bypasses the separate meter decrement
at `0x5a35ac1`.

1. The checks at `0x5a35b0a` and `0x5a35b1b` each require the high
   bit alone. The second dereferences the pointer in the next word.
   Either miss goes straight to `0x5a35c20`. Both hits increment the
   shared reference at the inner object's +8, then the meter of the
   sender at closure +0x48. The call at `0x5a35b8b` publishes a zero
   word and that shared reference through `0x581b0c0`.
2. The closed path releases the clone at `0x5a35c03` and reverses the
   meter at `0x5a35c17`. All ordinary paths converge on the sender at
   closure +0x70. At `0x5a35cd3`, `0x581b6b0` takes the original 64-byte
   envelope. Rejection calls `0x5a4c620` before undoing the second
   increment at `0x5a35d70`. Both outcomes return to the input loop.
3. The rejected original's destructor follows the nested variant
   through `0x5a4bfb0` and deallocates 400 bytes. Its signed relative
   table at `0x939388` has six entries. Entry zero leads to
   `0x5a4bff0`, which releases the same owner through `0x64e4cb8`.
   A direct shared variant also uses that slot but skips the copy.

The [Rust channel](../../../src/net-utils/src/channel.rs) owns the
blocking loop and both best-effort sends. The caller supplies the
borrowed projection. The [probe](src/main.rs) instantiates the two
tag checks and Arc clone. Replay and transaction are inferred roles
from the shared producer specialization. The remaining message types,
other captures, dynamic waker identities and application routing are open.

## Comparison and scope

[Records](records.json) cover the four complete target FDEs, including
the two drop routines and the closure destructor, the independent
[linked body](linked.hex), atomics, exception call sites, direct calls,
indirect sites and RIP-relative references. The Rust probe has 4,151 bytes
and 33 LSDA rows against 2,760 and 27. It inlines queue operations
and calls two Tx::find_block specializations. The node instead calls
two push helpers. The link also drops the three channel endpoints
separately. No masks, window registration, twin reuse or gate change.

The [upper census](upper.json) takes the union of 86 inventory entries
and 95 registered first-party transport starts at or above 0x4780000.
It rechecks whole FDE digests, including 91 registered comparisons
(40,679 bytes), four mismatches (15,487 bytes), eight unregistered
leads (11,650 bytes) and two entries now assigned to serialization
(1,724 bytes). The four mismatches start at 0x5ab2680, 0x5ab2e60,
0x5ab4390 and 0x5ab5be0. Incoming .data.rel.ro relocations give 27
slots for 18 targets. The linear disassembly gives 305 RIP-relative
.rodata references to 180 addresses. These may include interior
pointers. Computed and transitive references, literal lengths, table
ownership and the lower slice remain outside this count. It cannot
establish total_function_windows or identity.

### Direct data references for the four open polls

The 58 direct references in these bodies have individual lengths and
hashes in upper.json. For format strings the checker walks the literal
lengths, argument markers and terminator. It uses the memory operand
widths for numeric constants. Plain strings have separately passed
lengths. The tagged length 0x33 at 0x5ab4c3d yields 25 bytes, while
0x35 at 0x5ab4d01 yields 26. The two diagnostics differ.

| Poll | References | Relative tables | Entries checked |
| --- | ---: | ---: | ---: |
| Connect | 6 | 3 | 12 |
| Client write | 11 | 6 | 25 |
| RPC read | 26 | 7 | 30 |
| Write body | 15 | 5 | 20 |

The checker verifies the signed dword load, table-base addition and
indirect jump. Connect saves two registers between the add and jump
at 0x5ab27d3. All 87 entries land on decoded instruction boundaries in
the corresponding FDE. The counts describe the selected spans. They
do not establish reachability of each coroutine state or equality of
the Rust link. The corruption test redirects each table's first entry
to the table itself.

### Ownership cross-check

The separate [owner snapshot](https://github.com/lalalune/hyperliquid-source/tree/1183c359e4604db71899ca92b082cea5c0fc5e89/research/work-items/RE-001-node115-function-owners)
attributes both the closure and 0x5ab6df0 to channel.rs line 117.
It disagrees with six selections, including two now in serialization,
two action-wire leads, one std lead and an unresolved shared inventory
entry. It also suggests [22 other FDEs](ownership.json) totalling 33,016
bytes. Six come from type names, thirteen from callers, two from split
type labels and one from an inlined location. Names and caller counts
do not establish transport ownership. Several entries have other
registrations. None are added to the 105, registered or reclassified.
Pass the unmodified owners.tsv.gz from that revision as
`--owners PATH` to census.py to recheck the separate comparison.

## Evidence

Change types: non-ui

Proof of change: [Channel tests](../../../src/net-utils/src/channel/tests.rs)
cross 32-slot blocks, exercise all four closure combinations and check
drop order with two rejected outputs. [Offline controls](../../../tests/test_transport_b_forward_115.py)
swap both sender and meter positions, change branch and call instructions,
damage the closure and drop tables, and reject stale extents and hashes.

Test results: Run at repository root with GNU objdump 2.42, Python 3.12
and rustc 1.95.0. The edition 2021 driver uses release opt-level 3,
ThinLTO, checked overflow and tikv-jemallocator 0.6.0. Only the local
crate tests execute. For a fresh selection from Git, pass `--write`
to census.py with the baseline commit available.

```bash
p=research/work-items/RE-012-i3911-b-forward
bash "$p/rebuild.sh"
python3 -B "$p/census.py"
python3 -B -m unittest -v tests/test_transport_b_*_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features --release
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [Offline results](offline.log). Neither linked driver nor
captured executables were run.

## Follow-up, 2026-12-23

[cgu-placement](cgu-placement/README.md) (partial) reproduces the sizes of the three tokio list callees
with a multi-unit build and localizes the remaining gap to codegen-unit placement of the receive chain.
