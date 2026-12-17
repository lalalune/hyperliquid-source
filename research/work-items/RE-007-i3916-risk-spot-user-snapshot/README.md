# RE-007 #3916 · Per-user nested map snapshot

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `432bf79d6e7fe10a6a022f9ce7d14f1ed4486f55`. Component `risk`.
Only ELF VA `0x3bf5fc0..0x3bf61ca` receives first-party comparison credit.

## Evidence

- Change types: non-ui
- Proof of change: the 522-byte FDE was an uncompared bracket in both
  RE-001 and the RE-007 mapped inventory. The new Rust object matches
  500 bytes raw and all 498 bytes outside its six RELA fields. One
  relocation-qualified window, no raw-equal windows or mismatches here.
- Test results: two identical independent builds, eleven rejected corruptions,
  three Rust tests passed. Python 3.12, pyelftools 0.33, GNU c++filt 2.42,
  rustc 1.95.0. No capture execution.
- Runtime logs: `offline.log` has the unlinked and captured bytes, actual
  symbols, differing offsets and checks. Workspace prefixes are shortened.

Run from the root. The release build uses ThinLTO, 16 codegen units,
overflow checks, opt-level 3, v0 mangling, saved objects and empty Cargo
homes. `--write` refreshes `records.json` and `snapshot.bin`.

```sh
d=research/work-items/RE-007-i3916-risk-spot-user-snapshot
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-risk-spot-user-snapshot/Cargo.toml
python3 "$d/residuals.py"
sha256sum -c "$d/MANIFEST.sha256"
python3 tools/byte_window_overlaps.py
```

## Target observations

The call at `0x296a781` reaches the reader through GOT `0x64e6d18`.
It passes a result buffer, state pointer and key. The reader selects the
map at state +0x550. A high-bit-only first word selects the tree. It compares
20-byte keys at node +0x168, stepping over 32-byte values and descending
through children at +0x248. The other path searches the wrapped deque,
checks the returned index against length and takes a 32-byte value at
+0x18 of a 56-byte row. A miss returns words [0,8,0,0]. A hit clones the
inner map, preserving tree versus deque even for an empty tree.

| Object field offset | Binding |
| --- | --- |
| 77 | GOT 0x64dfb50, GLOB_DAT memcmp |
| 250 | 0x4551930, deque binary search |
| 329 | 0x4585ed0, deque clone |
| 433 | 0x39290b0, recursive tree clone |
| 512 | Location 0x646f278, exact rustc alloc btree/map.rs path, line 306 column 46 |
| 518 | GOT 0x64df830 to 0x1680c10, Option unwrap panic with verified literal |

Only the four-byte disp32 fields are excluded from byte equality. All
addends are −4. The verifier follows the Location's object relocation
across codegen units and compares the entire referenced path. Each
destination is pinned independently. The three collection helpers are
already registered as rust-alloc. Their full implementations and the
runtime libc selection are outside this comparison.

## Inferences and limits

The enclosing spot type and user key are inferred from the mapped risk
neighbourhood and the 20-byte comparison. The inner 16-byte rows use two
u64 representatives. Field names, units and the meaning of this balance
or position data remain unknown. The caller frees deque backing storage
with a 16-byte stride at 0x296a8f4. The next question is how its consumer
0x2348510 interprets those two words. The Rust probe keeps search and
clone symbols out of line. A non-LTO build produced 507 bytes with different
block placement. An experimental LLVM tail duplication penalty of zero
crashed rustc and was discarded. No custom LLVM settings enter the match.

## Denominator

`residuals.log` reconciles the older 105 risk bracket leads against the
registry at this change. Exactly 78 starts are in this worker's slice.
All 78 extents were rechecked against .eh_frame. Of these, 25 were
registered to risk, nine to other first-party components, and one to
vendored crates. **43 remained unregistered (73,766 bytes)**.
`residuals.py` reports live counts, which can change. Registration does
not certify ownership or match quality. This ledger omits functions
outside those historical brackets. No gate change or full denominator.
