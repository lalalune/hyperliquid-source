# RE-001 #3914: byte-identity attempt for sweep selection callback 0x24e5f90 (not identical; recorded)

- Component ID: l1-shared (issue #3914). The callback's behaviour was executed in
  `RE-001-i3914-l1-shared-sweep-selection-exec` (498 vectors); this packet is the time-boxed (45 min) rebuild
  attempt asked for in that lane, recorded although it did not reach identity.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is never executed.
- Source commit: origin/main `5098d68204`.
- Claim status: observation for the target facts and the probe comparison; the source shape (rayon, indexmap,
  closure nesting) is inference supported by that comparison. No window, no identity credit, no gate change.
- Scope: the FDE `[0x24e5f90, 0x24e61af)` (543 B, 144 instructions, including the landing pad).

## Reproduce

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-rebuild-sweep-selection/verify.py           # target facts
python3 -B research/work-items/RE-001-i3914-l1-shared-rebuild-sweep-selection/verify.py --build   # + probe
(cd research/work-items/RE-001-i3914-l1-shared-rebuild-sweep-selection && sha256sum -c MANIFEST.sha256)
```

`--build` runs `cargo +1.95.0 build --release --offline --locked` in `probe/` with the target directory
`work/sweep-selection-probe-target`, takes the probe's only `Folder::consume_iter` symbol and compares its
instructions with the target's (capstone text, hex values of 4+ digits masked). Dependencies come from the local
cargo cache, pinned in `probe/Cargo.lock`: rayon 1.10.0, rayon-core 1.13.0, indexmap 2.15.0, hashbrown 0.17.2,
tikv-jemallocator 0.6.0 and tikv-jemalloc-sys 0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7. Profile:
opt-level 3, ThinLTO, overflow checks. A build from an empty target directory gave the same records.

## Evidence (target)

- rustc: the binary's std paths carry `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/`, the 1.95.0 commit used
  for the probe.
- The callback reads the folder `(cap, ptr, len, &P)` in RSI and the iterator `(begin, end)` in RDX, returns the
  folder through RDI and pushes one 20-byte key at a time with a GOT call to `0x43bc600` (`0x24e60eb`, slot
  `0x64e4d30`), which calls `finish_grow` with align 1 and element size 20: `RawVec<[u8; 20]>::grow_one`. The
  landing pad frees the Vec with `_rjem_sdallocx(ptr, cap*20, 0)` through slot `0x64df4a0` -> `0x635de30`.
- The 20-byte key is copied from the row to `[rsp]` once before the five dispatcher calls (`0x24e6016..0x24e6022`,
  RDX = RSP) and again before the lookup (`0x24e6097..0x24e60a3`, RSI = RSP). The loop keeps the row base in RBP,
  recomputes the key pointer (`0x24e5fd0`) and keeps the end on the stack (`0x24e6132`).

These shapes identify the function as rayon 1.10.0's default `Folder::consume_iter` for
`FilterMapFolder<ListVecFolder<[u8; 20]>, &P>` fed through `MapFolder<_, Bucket::refs>` from indexmap's rayon
`par_iter` over 0x60-byte buckets (key at `+0x48`), collected as `IndexSet` (`collect_vec_list`, matching the owner
set builder `0x2a8ccc0` of `RE-001-i3914-l1-shared-owner-set-exec`).

## Implementation and comparison

`probe/src/main.rs` (MIT): an `Exchange` with an `IndexMap<[u8; 20], Row>` at `+0x968` and a lookup structure at
`+0x3c58`, `#[inline(never)]` stand-ins for the dispatcher (`value(ex, tag, user: [u8; 20]) -> u64`) and the lookup,
a `keep` closure capturing `(&counter, ex)` and `par_iter().filter_map(|(k, _)| keep(k).then(|| *k)).collect()`
into an `IndexSet`, with tikv-jemallocator as the global allocator.

Result (`records.json`): probe 515 B / 137 instructions against 543 B / 144; 90 of the 144 masked instruction texts
are equal in sequence, with the same CFG, call order, Vec push, folder write-back and landing-pad structure. The 28
differing hunks fall into four classes:

1. Key copies: the probe passes the row pointer (R15) to all six calls; the target copies the key to `[rsp]` twice
   (8 instructions). The stand-in dispatcher is analysable, so LLVM knows it does not write its argument.
2. Register assignment that follows from 1 (exchange in R13 vs RBP, Vec length in RBX vs R12, landing-pad registers).
3. Loop induction: the probe advances a key pointer with an end test on `r15 + 0x18`, the target a row base with
   the end on the stack.
4. The grow call: the probe calls a local `grow_one` (`e8 rel32`, 5 B); the target goes through the GOT (6 B), so in
   #115 that instance was not in the same LLVM module. One `nop` padding form also differs.

Variants tried (development runs, not replayed): dispatcher taking `&[u8; 20]` with a local copy and the lookup by
value (the copies then match, but the filter-map closure is no longer inlined into `consume_iter`: a 296-301 B outer
function plus a 257 B closure, whose body does reproduce the copy-once / copy-again pattern), `then_some`,
`if .. { Some } else { None }`, the bucket computed from the reference before the copy, a `keep` taking the key by
value, an opaque dispatcher (`black_box`), with and without the jemalloc allocator, and codegen units 1 (the
callback disappears into the bridge), 4 and 256. None gave the target's inlining together with its copies.

## Results and limitations

- Not byte-identical; no window, credit or gate change. The probe reproduces 90/144 instructions and the whole
  structure; the remaining gaps are the argument-copy semantics of the two external callees, the loop induction
  form and the GOT call to `grow_one`.
- Next question: which callee attribute or crate split makes LLVM keep the copies while still inlining the closure
  (for example, the dispatcher and lookup in an upstream crate without cross-crate inlining, and `grow_one` shared
  from an upstream instance); without that, this window stays uncredited.
