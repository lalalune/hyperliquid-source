# RE-006 #3915 · Removal and demotion at 0x2dcb770

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF virtual addresses. Source baseline 589577fc5a plus this lane's
[option cleanup](../RE-006-level-option-2ddd410/README.md). Static only.

## What happens when the price key is absent?

The two representations differ. A compact miss returns immediately.
A tree miss still reaches the size check, so an already short tree can
convert to compact storage even when removal returns None.

* 0x23ce3e0+0x1d30 calls 0x2dcb770 and the following instruction tests
  tag 2. Two caller Locations identify book_orders.rs and level.rs.
  The complete callee spans [0x2dcb770,0x2dcbc09), FDE 0x11a5a5c.
  All 250 instructions are structurally reachable from entry or the
  three landing pads, treating calls as potentially returning.
* At +0x18 the zero-minus-tag overflow test distinguishes the tree
  sentinel 1<<63. The compact search calls 0x24c8ac0. A miss writes
  2 at +0xa4 and jumps to +0x454. On a hit +0x120..+0x128 scales
  the wrapped index by 136. The shift helper at +0x232 is 0x24df610.
* Tree search uses signed key comparisons (+0x55..+0x61). Empty root
  (+0x24) and exhausted height (+0x87) branch to +0xe1, writing 2
  and loading the length at +0xe9. The occupied case calls 0x26e0050
  and the value-copy path reloads length at +0x20c. At +0x2ba..+0x2d6
  the sentinel test and unsigned length < 32 are ANDed. Thus 31 takes
  the conversion and 32 skips it. A compact map skips it at either size.
* +0x2e4 and +0x2ec clear the root and count before 0x236ca30 collects.
  +0x37a reloads the root. +0x3f6 calls 0x2480ed0 on the old iterator.
  The 19 bytes at +0x3fb and +0x46b install identical deque fields,
  including head zero, on normal return and on iterator unwind.
  The collector landing pad at +0x480 skips this install. Both paths
  reach 0x2ddd410, followed by resume, with panic cleanup at +0x493.

## Rust comparison and controls

The verifier reuses the MIT priority-range sources with priorities before
the ring, the same layout as the option packet. It forces inlining of
demote_if_small and exposes one invariant to rustc via assert_unchecked.
After mem::take replaces the tree payload, collection consumes only the
detached tree. No code can change the discriminant behind the exclusive
borrow before assignment. The hint applies only to that variant, with
no assumptions about root contents, row count or target bytes. This
is a build hypothesis. There is no claim that the original used unsafe
Rust or the same attributes. Without either change the probe gives
1,105 bytes. Forced inlining alone gives 1,268. Both are excluded.

Two fresh builds agree on the selected records. The unlinked body matches
1,146/1,177 bytes. Seven R_X86_64_PLT32 fields use target-derived call
bindings. The GOTPCREL field uses the unique RELATIVE slot 0x64df4c0
for panic_in_cleanup at 0x1680cab. Placement uses S+A-P, A=-4. All
1,177 bytes then match with no masks. Frame references are checked
separately from the CFI. CIE with personality 0x5cad7b0, CFI and
the exception table at 0x282520 agree, including padding.

[windows.json](windows.json) retains input hashes, raw object bodies,
relocation fields and unwind bytes. [offline.log](offline.log) records
the differences, bindings, controls and same-build helper comparisons.
[bodies.bin](bodies.bin) contains only the placed removal function.
Five callees match outside compiler relocation fields. No helper gets
additional credit. The iterator drop was 1,014 bytes versus 1,030 and
is unresolved. Register this specialized level path once in orderbook.
No general L1Map ownership, transitive helper, vtable, data, whole-ELF
or runtime equivalence claim. No gate change.

## Reproduce

From repository root on Linux x86-64 with work/ available, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. Direct rustc +1.95.0, edition 2024,
-O, overflow checks, four codegen units, rlib into ThinLTO staticlib
with saved objects. Neither probe nor captured code runs.

```sh
p=research/work-items/RE-006-level-remove-2dcb770
python3 -B "$p/verify.py" --rebuild >work/remove-rebuild.log
cmp "$p/offline.log" work/remove-rebuild.log
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial generation uses --write, registration --register. The verifier
rejects truncation, every changed call field, mutations of ordering,
stride, boundary, root reload, exceptional install, CFI and LSDA.
Next resolve the iterator drop at 0x2480ed0 and its nested tree loop.
