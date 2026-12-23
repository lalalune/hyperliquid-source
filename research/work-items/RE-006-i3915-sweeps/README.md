# RE-006 #3915 · Reason-12 cancellation over a book snapshot

Component `orderbook`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Does an
independent Rust sweep reproduce all four full functions, including the
ring-clone slot, iterator, capacity spill and cleanup?

**Four of four complete sweep bodies match outside their 14 RELA fields
each.** One unplaced 775-byte compiler section serves four different
sets of destinations. These replace the four existing comparisons in
`fp-orderbook-p03.json` under the same IDs. No new intervals or gate changes.

## Evidence

All addresses are ELF VAs. The verifier decodes each incoming call from the
parent FDE and the outgoing cancel at sweep +0x253, then checks the selector
call at cancel +0x171 and the unlink call at +0x22d or +0x218. Ends are
exclusive. The two cancellation conventions apply to the *next* call from
cancel to unlink. All four sweeps copy a 20-byte key.

| Parent / call site | Sweep FDE | Cancel | Selector | Unlink | Key to unlink |
| --- | --- | --- | --- | --- | --- |
| 0x55c46c0 / 0x55c48c4 | 0x58f9f90..0x58fa297 | 0x58f40f0 | 0x5913270 | 0x58e1f40 | copied |
| 0x54ca190 / 0x54ca2f4 | 0x58fa2a0..0x58fa5a7 | 0x58f43e0 | 0x59130b0 | 0x58e2a80 | borrowed |
| 0x55c49c0 / 0x55c4bc4 | 0x58fa5b0..0x58fa8b7 | 0x58f46b0 | 0x5913270 | 0x58e1400 | copied |
| 0x54c9c70 / 0x54c9dd4 | 0x58fa8c0..0x58fabc7 | 0x58f49a0 | 0x59130b0 | 0x58e36c0 | borrowed |

At +0x26 the subtraction tests the word at book +0xe8. Overflow singles
out the signed 64-bit minimum. That path checks +0x100, then clones a
nonempty tree at +0x59 or takes the missing-root panic. The other path
calls the deque clone at +0x6f with RDI pointing to RSP+8. The last
temporary read at +0x83 precedes the snapshot store at +0x88. The
capacity spill uses RSP+0x28 and the iterator occupies RSP+0x50.
The deque advances by 112 bytes and switches spans on exhaustion.
The tree calls 0x5135280. At +0x22d the common path starts copying
the key to RSP+0x30. EDX is 1 and R9D is 12 at the callback. A landing
pad at +0x2ec drops the snapshot if iteration or the callback unwinds.

## Implementation and comparison

[sweep.rs](sweep.rs) adapts the repository's MIT
[snapshot projection](../RE-006-i3915-user-snapshot-sweeps/sweep.rs),
[copied](../RE-006-i3915-book-user-cancel/README.md) and
[borrowed](../RE-006-i3915-borrowed-user-cancel/README.md) cancellation
evidence. The interpretation is a cloned hybrid map that can be traversed
while the original mutates. The current pinned `src/node115-base/src/l1_map.rs`
uses a row-size-dependent demotion threshold. This sweep's 112-byte rows
retain the 32-entry threshold. The key change in code generation is binding
the iterator before consuming it.

```rust
let snapshot = book.users.clone();
let users = snapshot.iter();
users.for_each(|(u, _)| cancel(book, *u, true, ex, j, 12));
```

The [original packet](../RE-006-node115-orderbook-p03-user-sweep-58f9f90/README.md)
remains intact. Rechecking its body and recorded RELAs gives 51 differing
non-relocation bytes per FDE. A new control compiles the same source above
with `snapshot.iter().for_each(...)` instead of the binding. It reproduces
the [second negative](../RE-006-i3915-user-snapshot-sweeps/raw.bin) byte
for byte. Its 28 non-relocation differences are all RSP displacements.

LLVM's before/after stack-coloring output in [records.json](records.json)
explains the change in this build. Both forms have a 72-byte iterator in
frame object 3. The chained form has lifetime markers on it and eliminates
the 32-byte clone temporary, object 1, sharing the iterator slot. With the
binding, the iterator has no lifetime markers. LLVM keeps object 1 and
eliminates the snapshot, object 4. Clone and snapshot now share RSP+8.
This identifies a sufficient Rust spelling. The original syntax remains
unknown.

| Per FDE | Raw equal / 775 | Equal outside RELA / 719 | Outside differences |
| --- | --- | --- | --- |
| Original registration | 676 | 668 | 51 |
| Chained control | 699 | 691 | 28 |
| Bound iterator | 727 | 719 | 0 |

The total is 2,908/3,100 raw equal, zero raw-equal bodies, 2,876/2,876
non-relocation bytes equal and four relocation-qualified bodies.
[bodies.bin](bodies.bin) contains the unchanged compiler section once.
Only the 14 four-byte displacement fields per function are excluded
from the non-relocation metric. All 185 instructions decode per FDE.
Each actual RELA has addend -4. Applying S+A-P with the recorded call,
GOT, PLT and panic-data destinations gives 3,100/3,100 equal bytes.
These destinations come from #115. This does not predict independent
linker layout. The records include raw changes, placement hashes, field
symbols, decoded destinations, helper extents, call sites and frame bytes.

The tree, ring and exceptional map drops also match after their own
placements. The two families use distinct drop triples. The verifier
checks the allocator and panic GOT entries, resume PLT and JUMP_SLOT,
the personality pointer, 32-byte CIE, 84-byte FDE and 52-byte LSDA.
The compiler's 24-byte panic Location agrees with 0x64a3eb8. Its
R_X86_64_64 reference is checked against the target RELATIVE addend
0x4449e9 and the 90-byte sysroot path plus terminator, line 306 column 46.
No data, helper or unwind windows are added.

For each body 855 rejections cover every byte, all 14 wrong destinations,
56 malformed relocation values, truncation, a missing field, a shifted VA,
three sibling callbacks, three damaged unwind records and the chained
control. Three further checks damage the Location, path and file address.

## Reproduce

From the repository root with the Linux tools in [offline.log](offline.log)
run the following. The replay checks the installed replacements. Before
integration append `--before` to expect the four original rows instead.
Initial recording used `python3 "$d/replay.py" --before --write`. The
optional write flag emits only the three comparison outputs in this packet.

```sh
d=research/work-items/RE-006-i3915-sweeps
rustfmt +1.95.0 --edition 2024 --config skip_children=true --check "$d/sweep.rs"
python3 "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x58f9f90 --stop-address=0x58fabc7 artifacts/node/115/hl-node
```

The replay stages the two Rust sources in fresh temporary directories.
No Cargo dependencies or lockfile are involved. For each mode, once with
`--cfg copied` added to both compiler invocations and once without, it
executes these commands. The archive build runs twice per mode.

```sh
sysroot=$(rustc +1.95.0 --print sysroot)
rustc +1.95.0 --edition 2024 --test sweep.rs -o tests
./tests --test-threads=1
rustc +1.95.0 --edition 2024 --crate-type rlib -Ccodegen-units=256 -Copt-level=3 \
  -Coverflow-checks=yes -Crelocation-model=pie -Csave-temps -Cllvm-args=-inline-threshold=190 \
  -Cllvm-args=-print-before=stack-coloring -Cllvm-args=-print-after=stack-coloring \
  -Cllvm-args=-filter-print-funcs=sweep \
  "--remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860" sweep.rs
```

## Results and limitations

The two clean builds per variant agree on code, relocation records, stack
trace, helper sections, panic data and unwind records. Seven host tests per
mode cover layouts, empty and singleton inputs, wrapped spans, tree order,
31/32 and 63/64/65 sizes, keys differing at the last byte, repeat calls,
insertions, a user removed ahead of its turn and a failing callback.
Only synthetic Rust tests execute. No captured executable runs.

The actual selector and unlink are Rust ABI imports in the archive.
Journal, exchange and nested state are projections. The local tree clone
is 1,247 vs 1,386 bytes, deque clone 1,281 vs 1,168 and tree next 508 vs
540. Local cancellation measures 628 vs 740 copied and 612 vs 708 borrowed.
The four sweep matches do not establish transitive behavior, original
types, the meaning of reason 12, complete linked data, the orderbook
denominator or whole-node equivalence. Next reconcile the projected row
clone and per-user helper builds with their separately matched callees.
