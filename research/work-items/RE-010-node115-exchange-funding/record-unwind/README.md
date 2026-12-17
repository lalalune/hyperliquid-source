# RE-010 #3919 exchange record ownership on user faults

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d66b6f4f2f991f2936d8cc2f453f779aca472544. MIT, offline only.

## Reproduce

From repository root with rustc 1.95.0, Python 3 and GNU binutils

    p=research/work-items/RE-010-node115-exchange-funding/record-unwind
    bash "$p/check.sh" > work/replayed.log
    cmp "$p/offline.log" work/replayed.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: [Previous fault trace](../compact-fault-frontier/) stopped
before cleanup and assumed four slots. Decode the zPLR CIE and PC-relative
FDE augmentation for ELF VA 0x4205370. All eight call-site entries at
0x332520 are logged. Both fault calls are inside [0x4205d82,0x4205da6).
The growth call has its own landing stub. All six stubs converge at
0x4205db4. Interpret 0x43bc2f0 through its real indirect caller and supply
a successful finish_grow result at 0x43bd550. On the two faults inject
a synthetic exception token at the table-selected landing pad, observe
the release request through slot 0x64df4a0 and verify the token survives
to _Unwind_Resume. The stack words at +0x40 and +0x48 supply capacity
and pointer. The length at +0x50 does not determine release size.

Test results: [offline.log](offline.log) contains versions, hashes, raw
instructions, table and rows (prefix, bounds flag, time flag, allocated
and released bytes). All 20 cases matched at each Rust optimization level
0 and 3. Only timed nonempty prefixes allocate and release 288 bytes.
Changing the pointer offset, scale shift or growth stride was detected.
The Rust probe counts actual system allocator requests around the existing
settle_compact diagnostic return. No extra dependencies.

## Limits

Rust passes alignment 8 to rust_dealloc. The target passes flags zero
to 0x635de30. Standalone optimized grow_one is 38 bytes versus 100 for
the registered dependency. No ABI or byte identity, masks, new registration
or gate claimed. No actual panic dispatch, unwinder, allocator internals,
allocation failure or second growth tested. Next connect compact positions
to the cross-user reduction and residual writes.
