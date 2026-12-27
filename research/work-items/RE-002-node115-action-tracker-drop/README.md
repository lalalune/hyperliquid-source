# RE-002 #11390 · Nested map destructor at 0x38fb430

Foundation, dependency `rust-core`. Reference and source base
`e558ef9e57044b574eaedf34351c5647cdc0fb97`. Static comparison with
Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses with exclusive ends.

## Result

The complete `0x38fb430..0x38fb638` FDE matches Rust 1.95.0
`core::ptr::drop_in_place::<ActionTracker>`. [bodies.bin](bodies.bin)
has 474 of 520 raw bytes equal and all 468 bytes outside 13 ELF RELA
fields equal. [placed.bin](placed.bin) has all 520 bytes equal after
observed placement of seven symbols. The CIE, CFA, personality, LSDA
and seven call-site entries agree. Only this destructor receives credit.

## Evidence and model

The [vote tracker result probe](../RE-008-staking-tracker-result-drop-3009d40/README.md)
traces two calls in the owning iterator at 0x393e830 to the same
ActionTracker value drop. This packet checks the direct calls at
0x393e886 and 0x393e8b0 and isolates the previously open destination.
The field model adapts [the tracker](../RE-008-alt-state-type-decoders/harness/state/l/src/votes.rs)
and [nested state types](../RE-008-alt-state-type-decoders/harness/state/l/src/lib.rs)
without their decoders. Field names are descriptive. The owner table
reports different caller owners. The measured symbol is compiler drop
glue, filed under foundation/rust-core alongside the other dependency
work. No first-party credit is requested.

* A nonempty allocation at offset 0 is released with byte alignment.
  The tracker model starts with a String.
* The word at +24 distinguishes a tree from a ring. The tree path builds
  an owning iterator on the stack and calls 0x3940590. The ring computes
  two slices of 40-byte rows, calls 0x45305c0 on each, then frees the
  backing allocation. Cleanup can call the same slice helper again.
* The next map begins at +72. The ring release multiplies its capacity
  by 32. The tree loop at 0x38fb5c0 calls dying_next until the first
  word of its result is zero. The cleanup path calls 0x38fb0f0 on the
  same map at +72.

The [previous drop survey](../RE-007-node115-state-value-drops/README.md)
reported 440 or 456 bytes with an out-of-line BTreeMap destructor.
[main.rs](main.rs) retains both owning iterator specializations. A
custom Store destructor takes the large map into its owning iterator
and drops it, or drops the small ring in place. Each variant has a
single owner. ManuallyDrop prevents a second drop. This exposes
iterator construction to inlining. The result does not establish the
original source spelling or unique type layout.

## Placement and limits

[verify.py](verify.py) checks the exact object field list, symbol
identity, kinds and addends. Field width is four and addend is -4.
The placement uses the registered addresses below, subtracting four
and the field address. It compares the result with no mask. The two
GOT slots have R_X86_64_RELATIVE records. The PLT jump slot at
0x64ee178 names _Unwind_Resume. [records.json](records.json) preserves
the individual fields and both representations' digests.

| Offsets | ELF kind | Destination |
| --- | --- | --- |
| 32, 255, 357, 479 | GOTPCREL | 0x64df4a0 points to sdallocx at 0x635de30 |
| 176 | PLT32 | owning iterator drop at 0x3940590 |
| 213, 224, 448 | PLT32 | slice drop at 0x45305c0 |
| 407 | PLT32 | dying_next at 0x3905690 |
| 487, 516 | GOTPCREL | 0x64df4c0 points to panic_in_cleanup at 0x1680cab |
| 502 | PLT32 | second map cleanup at 0x38fb0f0 |
| 510 | PLT32 | unwind resume at 0x63f0a50 |

The iterator, slice and second map cleanup probes also match outside
relocations with equal unwind records. The local dying_next helper
has the same 938-byte extent as its registered destination but differs
in fixed bytes. Its instruction order remains a separate question.
No helper, full link or runtime behavior is claimed.

## Reproduction

Use Python with repository dependencies and Rust 1.95.0 with the
x86_64-unknown-linux-gnu standard library. From repository root run

```sh
p=research/work-items/RE-002-node115-action-tracker-drop
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_action_tracker_drop_115.py
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

[offline.log](offline.log) records two clean builds at opt-level 3,
checked overflow, 16 codegen units and ThinLTO. The allocator adapter
follows the [boxed row probe](../RE-002-node115-p08-order-row-box-drop/probe/main.rs).
Only objects are compiled with a no-op linker. Nothing from the node
or probe is executed. Ordinary enum drop yields 456 bytes. Widening
the validator key preserves 520 bytes and fails comparison. A shortened
frame, one changed bit at each fixed position separately and all 13
changed displacements also fail.
