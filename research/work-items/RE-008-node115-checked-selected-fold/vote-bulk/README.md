# RE-008 #3926 · Ordered vote keys into the B-tree

Consensus and rust-alloc, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c6d2881fe06c99c48fc4c6a044ebda918843e825. MIT harness,
sysroot MIT OR Apache-2.0.

## Reproduce

From repository root on Linux x86-64 with work/ present

```sh
q=research/work-items/RE-008-node115-checked-selected-fold/vote-bulk
python3 "$q/replay.py" >work/bulk3926.log
diff -u "$q/offline.log" work/bulk3926.log
sha256sum -c "$q/MANIFEST.sha256"
```

Direct rustc 1.95.0 via vote-pivot (edition 2024, optimized PIC,
overflow checks, 16 CGUs, ThinLTO import limit 70), Python 3.12.3,
binutils 2.42. The temporary crate also exports append and split_off
callers for the same set type. These keep shared repair code live.
Their presence in the original application is unknown. Only synthetic
Rust tests run, with no captured execution or Cargo resolution.

## Evidence and implementation

Change types: non-ui

Proof of change: vote-pivot produced a 2121-byte bulk_push. In this
build the collector relocation at ELF VA 0x451dc2d names the 1713-byte
specialization, distinct from the append and empty-key alternatives.
The local section relocation at 0x359625c binds the 660-byte repair.
At 0x3596242 the right count is loaded as u16 at node +230.
At least five skips repair. Otherwise 0x3596250 computes five minus
that count for argument two. The helper rejects a resulting right
count >=12 and a left count below the transfer count before writing
either count. Its first memmove shifts keys from +8 by 20 times the
transfer count. A second move/copy pair handles internal edges.

Runtime logs: [offline.log](offline.log) records complete FDEs, raw
bytes and all four-byte relocation fields. Resolve each as destination
minus field VA minus four without masking. File offsets subtract
4096 for code, 8192 for Location records and zero for strings.
Six assertion/error strings and seven 24-byte records compare
directly, including separate checks of the object pointers and
target RELATIVE entries to the 91-byte node.rs path at 0x4344f8.

| VA | raw equal | outside fields | resolved |
|---|---:|---:|---:|
|0x451db50|389|389|425/425|
|0x3595c90|1637|1637|1713/1713|
|0x3520bd0|596|596|660/660|

Test results: two identical objects, 2798/2798 resolved bytes,
44 fields. Entry and field bit flips rejected. Six host tests
include duplicate and reverse-ordered keys around 12, 144 and
1728 entries. These check outputs without claiming branch coverage.

## Limits and controller handoff

Refine existing node115-rust-vendor-w7-rust-alloc-3595c90 and
node115-w4-thinlto-rust-alloc-3520bd0 with the vote collector
binding. No additional registration or gate. Allocator internals,
exception tables and consensus identity remain open. Next verify
whether the same partition retains the map iterator and quorum
caller bodies alongside collection and repair.
