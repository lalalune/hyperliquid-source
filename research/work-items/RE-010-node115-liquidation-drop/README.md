# RE-010 #3924 · Liquidation argument cleanup

Action dispatch, Rust core dependency. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f03b751d6a. Static analysis of ELF virtual addresses.
No captured program ran.

## Evidence

Which fields does the caller still own if the delegated call unwinds?
The three handlers pass the address of a stack local on the stack. Their
LSDA entries protect 41 bytes each, ending with the five-byte call.
The landing pads save the exception in RBX and pass the same address
in RDI to a cleanup function. Each cleanup call itself lies in an
action-1 region. [census.json](census.json) retains the three byte ranges
per handler, handler-relative offsets and destinations.

| Handler | Local from RSP | Protected start | Callee | Landing pad | Cleanup call site | Destination |
| --- | --- | --- | --- | --- | --- | --- |
| 0x262aa00 | +0x160 | +0x3e5 | 0x2c300a0 | +0x10da | 0x262bae5 | 0x25fa400 |
| 0x523e710 | +0xb0 | +0x1cd | 0x5571e70 | +0xfcd | 0x523f6e8 | 0x51c5e50 |
| 0x523d6b0 | +0xb0 | +0x1cd | 0x5570660 | +0xfcd | 0x523e688 | 0x51c5e50 |

At +7 each cleanup reads the qword at local +24. NEG on the sign-bit-only
value sets overflow and selects the tree at +32. Zero skips the release.
The remaining case uses pointer +32 and scales capacity by 32. Only
then does it check capacity +0 and release pointer +8 at 20 bytes per
entry. A tree-drop unwind at +0x17..+0x1c reaches +0x5b and repeats
that second check before resuming. Ordinary drops at handler offsets
+0x6e3 and +0x468 use the same tree destinations and field offsets.

## Implementation and comparison

[drop.rs](drop.rs) models a Vec of 20-byte keys and a deque-or-tree
map with 32-byte rows. The map is declared first and placed second.
Reversing the declarations yields a 78-byte function. The layout
explains the observed cleanup. Scalar identities and other fields in
the caller's local remain open.

Two clean rustc object builds agree. [bodies.bin](bodies.bin) contains
one unplaced section reused at two distinct complete FDEs. The second
cleanup has two callers and counts once.

| Interval, exclusive end | Raw equal | Outside relocation fields | Tree drop |
| --- | --- | --- | --- |
| 0x25fa400..0x25fa482 | 110/130 | 110/110 | 0x2474d20 |
| 0x51c5e50..0x51c5ed2 | 111/130 | 110/110 | 0x5246190 |

Zero raw-identical, two relocation-qualified, zero unmatched cleanup
functions. The five four-byte fields have addend -4. PLT32 +0x18
selects the tree. GOTPCREL +0x2c, +0x4f (tail jump) and +0x76 use
0x64df4a0 with RELATIVE addend 0x635de30 for sized deallocation.
PLT32 +0x7e reaches 0x63f0a50 and the _Unwind_Resume JUMP_SLOT.
After pointer normalization the CIE, personality, CFA instructions and
LSDA agree. Both compiled CFA tails have four additional DW_CFA_nop
bytes. The comparison requires precisely that padding difference.

The verifier checks both 845-byte tree targets against the registered
[RE-002 builds](../RE-002-node115-hashbrown-residual-navigation-link/README.md).
The tree emitted by this harness differs at 14 non-relocation bytes in
each case. Two pairs of moves at +0x43 and +0x1f4 are in reverse order.
The complete unplaced and target bytes and field lists are under
`tree_trial`. No new tree, allocator, vtable, caller or first-party
credit. Final linking, original type definitions and identity remain open.

## Reproduce

Run from the root with the locked offline action-dispatch harness
dependencies, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
The verifier records the lock and source hashes and rustc flags.
It rejects all 260 individual low-bit changes, four extent changes
and six unwind mutations. Rust tests exercise both representations
with zero, one and twelve keys using the host allocator.

```sh
p=research/work-items/RE-010-node115-liquidation-drop
python3 -B "$p/census.py" >work/drop-repeat.log
cmp work/drop-repeat.log "$p/offline.log"
rustc +1.95.0 --edition=2021 --test "$p/drop.rs" -o work/drop-test
work/drop-test
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate with `python3 -B "$p/census.py" --write >"$p/offline.log"`.
Next trace the fields beyond byte 55 through the call at 0x262ae09.
