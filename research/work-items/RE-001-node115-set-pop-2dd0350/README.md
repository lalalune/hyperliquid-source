# RE-001 #3906 · Which end of the set map is evicted?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8b06986451. One base L1Map pop operation. No credit for
dependencies or the caller.

## Observations

A direct E8 scan of .text with boundary checks from enclosing FDE starts
finds one call at 0x2754f54 in [0x2754e50,0x2755004). The same caller
uses [the set insert](../RE-001-foundation-insert-2dc8e90/) at
0x2754ea5. At 0x2754f40 it compares the length at +24 with the limit
at +72, skips the pop on unsigned below or equal and passes the same
map in RSI. It tests the result tag at stack +72 against zero, and
checks the returned set at stack +88.

FDE 0x11a60d4 covers [0x2dd0350,0x2dd0648). Tree descent repeatedly
takes the first child at node +0x170. The word at +0x16a is checked
at 0x2dd03fe. The code clears the depth and index and calls 0x26e1000
at 0x2dd0436. It then tests whether the tree length is below 32
at 0x2dd04ac, even on an empty tree. The ring branch at 0x2dd044a
returns absence on zero length. Otherwise it increments the head,
wrapping to zero at capacity, decrements the length, and loads the
old head at stride 32. On unwinding 0x2dd0630 passes stack +16 to
0x246e3a0 only if a row was present.

## Reconstruction and controls

[pop.rs](pop.rs) extends the [base map](../../../src/node115-base/src/l1_map.rs)
in the temporary build. It pairs ring pop_front and tree pop_first and
uses the existing demotion rule. The [set model](set.rs) uses a u64
key plus a BTreeSet of 20-byte values based on the insert and common
cleanup target. That interpretation does not establish the original
Rust names or the meaning of the keys.

Two 16-unit rustc 1.95.0 builds with LLVM inline threshold 305
give 736/760 bytes raw and 736/736 outside six four-byte fields.
The default threshold produced 686 bytes during exploration. Threshold
305 is a comparison setting, not an inferred build flag. The five PLT32
and one GOTPCREL fields have addend -4. Replaying the destinations in a
scratch buffer gives full equality. The saved body is unplaced. None of
the other 58 equal-size FDEs qualifies. Both one-byte shifts and each
low-bit flip fail with destination checks. The CIE, CFI instructions and
40 LSDA bytes at 0x282784 agree with four additional source CFI nops.

Tree remove_kv 0x26e1000 qualifies over 179 unmasked bytes of 219.
Collection 0x2358e80 (514 versus 555), iterator drop 0x2483b90
(988 versus 905) and set cleanup 0x246e3a0 (845 versus 139) miss in
this build. The insert packet independently matches the latter.
Unwind resume uses 0x63f0a50 and cleanup panic uses the GOT slot
0x64df4c0 resolving to 0x1680cab. No other direct data or vtable
reference occurs here. Next test the iterator destructor with retained
front and back walkers. Helper closure, data placement, final linking
and full foundation identity remain open. No gate change.

## Reproduce

Run on x86-64 Linux with Python assertions. The validator removal
build supplies two locked offline allocator builds. The check compiles
objects and reads ELF records. It never runs a captured executable.
[offline.log](offline.log) saves versions, input hashes, raw target
bytes, comparison output and negative controls. [census.json](census.json)
retains the fields, helper results and frame data.

```sh
p=research/work-items/RE-001-node115-set-pop-2dd0350
v=research/work-items/RE-001-node115-validator-removal-2dcabb0
for i in 1 2; do bash "$v/build.sh" work/pop-$i; done
bash "$p/check.sh" work/pop-1 work/pop-2 >work/pop-repeat.log
cmp "$p/offline.log" work/pop-repeat.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

To regenerate, append `--write` to the check command and then run
`python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`
and `make catalogue`.
