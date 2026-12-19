# RE-001 #3914: pending-agent expiry 0x3be8660 executed end to end on #115 bytes, checked against `consume_pending`

- Component ID: l1-shared (issue #3914, "Agent behavior vectors": emulate expiry `0x3be8660` and compare with the
  Rust model). The Rust model is `consume_pending` in `src/node115-agent-erase-state/cleanup.rs`.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main `33dd21267c` plus this lane's open owner-set packet.
- Claim status: observation for the executed results (state after the pass, table and tree invariants, which
  allocations stay live). The roles of the maps (pending, agent_to_user, nonces, the caller's map at exchange
  `+0x968`) are inference carried over from the packets listed under Evidence. No gate change, no window registered.
- Scope included: `0x3be8660` and every function it reaches by direct call, executed together (29 FDEs, listed
  below). Excluded: the caller `0x2bdf8f0` (only its call site and argument setup are checked), the landing-pad
  drop `0x3935f50` and `_Unwind_Resume` (unwinding is not modelled), the allocator and libc (hooked).

## Reproduce

Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
P=research/work-items/RE-001-i3914-l1-shared-pending-expiry-exec
python3 -B $P/verify.py > work/expiry.log; cmp work/expiry.log $P/offline.log   # about 20 s
(cd src/node115-agent-erase-state && cargo +1.95.0 test --offline --locked --features tracker --test expiry_115)
bash $P/rust_mutants.sh                                                        # caught 6 of 6
(cd $P && sha256sum -c MANIFEST.sha256)
```

verify.py reads the ELF only; `tools/x86_115.py` interprets the target instructions. Hooks: `malloc`, `sdallocx`,
`realloc` (slot `0x64df588`, used by the due-key Vec grow `0x43bd550`), `memcpy`, `memmove`, `memset`, `memcmp` and
the panic slots; `mallocx`/`rallocx` and `reserve_rehash` (`0x3edbd80`) raise if reached. `--write` regenerates
records.json and `src/node115-agent-erase-state/tests/expiry_vectors.tsv`; without it both are checked for drift.

## Evidence

Call site (checked): `0x2be3ecd` in `0x2bdf8f0` calls through slot `0x64e7900` (RELATIVE to `0x3be8660`) with
RDI = exchange `+0x3af0` (the tracker), RSI = a 12-byte stack copy of the block time, RDX = exchange `+0x968`
(`lea r13,[rbx+0x968]` at `0x2be3ea3`).

Layouts used to build the inputs, each read from the code that accesses them. Every map is an IndexMap of 0x48
bytes: entries Vec `(cap, ptr, len)`, `RawTable<usize>` `(ctrl, mask, growth_left, items)`, hasher `(k0, k1)`.

| Map | Tracker offset | Entry | Entry layout |
| --- | --- | ---: | --- |
| agent_to_user | `+0x90` | 0x30 | hash, agent `[u8; 20]` at +8, user at +0x1c |
| nonces | `+0xd8` | 0x40 | `VecDeque<u64>` (cap, ptr, head, len), hash +0x20, key +0x28 |
| pending | `+0x120` | 0x38 | hash, `BTreeSet<([u8; 20], time)>` (root, height, len) at +8, owner at +0x20 |
| caller map | exchange `+0x968` | 0x60 | 64 opaque bytes, hash +0x40, key +0x48 |

Set nodes: 32-byte elements from offset 0 (key, then the packed date as `i32`, seconds, nanos), parent at `+0x160`,
parent index `+0x168`, length `+0x16a`, edges from `+0x170`. Each input set is built by the target's own insert
`0x3900d60`, and a walk of the result must return the sorted, deduplicated rows and the stored length. Every key
hash is computed by the target hasher `0x4717440` and must equal SipHash-1-3 over the 20 key bytes (no length prefix).

Observed flow:

1. `0x3ed2e10` retains the pending entries through `0x3d96e50`. For each owner, `0x39139b0` (extract_if) moves out
   every element whose time is at most the block time: the predicate at `0x3913a43..0x3913a62` compares the date
   word signed (`setg`), then seconds and nanos unsigned (`seta`, `ja`); only a later time stays. The extracted
   keys go into a `Vec<[u8; 20]>` (grown by `0x43bc600`) and from there into one `BTreeSet<[u8; 20]>` (`0x3d3a760`,
   insert `0x34bd400`). An owner whose set becomes empty is dropped (`0x392ffe0`) and the rest shift down in
   order. The index table is then cleared with `memset(0xff)` and rebuilt in entry order.
2. `0x3be8660` walks the due-key set in key order (IntoIter `0x39094e0`). For each key it removes the
   agent_to_user entry: one entry is compared inline and cleared (`0x3ec5d20` erases its slot); otherwise
   `0x3ed4360` swap-removes it by hash. The nonce entry is removed (`0x4715f30`, swap removal `0x3ed5ab0`, buffer freed
   with `cap * 8`) unless the key is in the caller's map: length 0 skips the lookup, length 1 is compared inline,
   otherwise `0x3ed26e0` looks it up by hash. Only the deque's cap and buffer are touched (freed with `cap * 8`).

Vectors: 604 cases (4 written by hand, 600 seeded). 1,954 due keys, 2,335 set elements equal to the block time,
326 negative packed dates, 170 sets taller than one node, 322 cases with a key due under two owners, 676
agent_to_user removals (30 through the one-entry path), 471 nonce removals, 183 nonces kept because the caller's
map has the key, 643 owners dropped. Kept nonce deques must still hold their contents (head and wrap preserved). After each run verify.py checks every table (each full slot names a distinct
entry with its h2 byte, mirrored control bytes, `growth_left + items + deleted = capacity`), that the rebuilt pending
table equals a fresh insert in entry order, every tree's parent links, that the primary and named maps are untouched,
and that the live allocations are exactly the ones still reachable: the due-key set, its Vec and every removed
tree and nonce buffer are freed with their sizes.

| FDE | Size | Executed |
| --- | ---: | ---: |
| `0x3be8660` expiry pass | 804 | 146/165 |
| `0x3ed2e10` pending retain and index rebuild | 745 | 100/180 |
| `0x3d96e50` entry retain | 1,040 | 185/226 |
| `0x39139b0` extract_if next (predicate inline) | 592 | 130/147 |
| `0x4715f30`, `0x3ed5ab0` nonce removal | 310, 806 | 71/81, 149/188 |
| `0x3ed4360`, `0x3ec5d20` agent_to_user removal | 734, 371 | 139/167, 68/90 |
| `0x3ed26e0` caller-map lookup | 290 | 62/76 |
| 21 more (tree and Vec internals, hasher) | | see offline.log |

All 29 functions: 2,918 of 4,867 instructions executed (unexecuted ones are mostly panic and grow paths).

## Implementation and comparison

The results match an independent Python model (README reading above) in every case, and
`src/node115-agent-erase-state/tests/expiry_115.rs` replays all 604 target results through `consume_pending`, comparing
the pending list (order and set contents), agent_to_user order and the nonce rows. A second test moves the block time
1 ns earlier and requires some result to change.

Controls:

- 8 alternative readings, each contradicted by the target: due only when strictly before now (455 cases), unsigned
  date (199), shift instead of swap removal for agent_to_user (163) and nonces (118), first-seen instead of key order
  (53), nonces removed despite the caller's map (138), empty owner kept (344), emptied owners swap-removed (137).
  A ninth reading (a key due under two owners processed twice) cannot be told apart from state: the second pass finds
  nothing. The set deduplicates it anyway.
- 7 one-byte target mutants all change some result: the three predicate compares (`0x3913a48`, `0x3913a56`,
  `0x3913a62`), the agent_to_user one-entry length test (`0x3be878f`), both caller-map tests (`0x3be8877`,
  `0x3be88ae`) and the empty-set test (`0x3d96fe7`).
- `rust_mutants.sh`: 6 edits of `consume_pending` (`>=`, shift removal twice, ignoring the caller's map, keeping empty
  owners, reverse key order) all fail `expiry_115`.

## Results and limitations

- Behaviour item: expiry `0x3be8660` is now executed on #115 bytes and the Rust model agrees on 604 cases. Erase
  `0x3be79a0` and the two approval writes are still not executed (behaviour item stays open).
- The caller's map stands in with 64 opaque value bytes; only its keys and index are used by this pass. A nonce row is
  a `VecDeque<u64>` (the ring layout is read in the prune pass `0x3d97890`); `Record` keeps its contents in order.
- Inputs are well-formed maps built in the layouts above; allocation failure and panics are not exercised.
- No byte identity claim: 0x3be8660 is already registered as a relocation-qualified window
  (RE-001-agent-expiry-3be8660); this packet adds behaviour only. No gate change.
- Next: run the maintenance sweep `0x3be7fc0` the same way, fed by the owner set from 0x2a8ccc0
  (RE-001-i3914-l1-shared-owner-set-exec), and compare it with `sweep_agents`.
