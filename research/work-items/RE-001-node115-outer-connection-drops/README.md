# RE-001 #3929 | What does each outer connection future own?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs with exclusive ends. Catalogue comparison snapshot
`3dc4885888942e34ec993a8b8a346b6c2c229f15`. Compile-only static analysis.

## Evidence

The [capture packet](../RE-001-node115-connection-captures/) traces two
outer futures through trait objects to four inner task tables. The new
replay checks the RELATIVE drop and poll addends independently. It caught
an export error in the capture packet. Reuse of a loop variable stored
the last inner table in outer.table. The outer table loads, README and
ownership counts were correct. The capture replay now checks both
loads against the saved outer address and rejects inner table addresses.

| Producer | Table | Outer drop | Poll | Configuration drop | Specialized Arc slot |
|---|---|---|---|---|---|
| 0x2ad5600 | 0x64478d8 | 0x2a9e0f0 | 0x2ad5980 | 0x2ac7770 | 0x64e7270 |
| 0x2ad5280 | 0x64478b8 | 0x2a9fca0 | 0x2ad6560 | 0x2a94d30 | 0x64e7200 |

Each table gives size 0x340 and alignment 8. The drops dispatch on
+0x33a. State 0 releases the specialized Arc at +0xc8, an optional pair
at +0xd8 and a shared Arc at +0xd0. State 3 instead calls 0x2a9dcd0
at +0x198 and drops its configuration at +0xe8. Both paths then reach
0x2ab1370 with +0x28 and clean up a socket-like object at +0. They
call 0x26eace0, compare the descriptor at +0x18 with -1, conditionally
call close via 0x64dfe78 and invoke 0x2abbe70. They tail-jump to
0x2a96c30 with +0xa0. The landing pads also use 0x2abac90 and
0x2a9fc30. Both latter starts remain rust-core controls.

## Implementation and comparison

[outer.rs](outer.rs) extends the earlier capture model. A 40-byte layout
probe uses Option of OwnedFd, a registration stand-in and a separate
deregistration call. Only the standard descriptor ownership operation
is real. The wait object models size and drop order. No networking,
poll semantics, original Rust types or dependency graph are claimed.
The comparison also verifies the two configuration objects and enum
drop against the earlier compiled bytes.

| Start | Extent | Raw equal | Fixed equal | Fields | LSDA |
|---|---:|---:|---:|---:|---:|
| 0x2a9e0f0 | 570 | 441 | 426 | 36 | 124 |
| 0x2a9fca0 | 570 | 440 | 426 | 36 | 124 |
| 0x2abac90 | 80 | 57 | 52 | 7 | 28 |
| 0x2a9fc30 | 108 | 88 | 88 | 5 | 28 |

Before path remapping the normal objects differed at file byte 6993 (one-based), the directory letter in the tasks.rs panic path. Remapping the output directory to outer makes both builds agree.
[Raw records](records.json) retain bodies, FDE and
exception bytes, controls, symbols and bindings. Only four-byte PLT32
or GOTPCREL fields with addend -4 are excluded. All fixed bytes and
304 LSDA bytes agree. The replay checks RELATIVE slots, the close
GLOB_DAT import and all direct destinations. It requires one binding per
symbol and one symbol per destination. These target-derived observations
leave independent placement, CIE, personality and actual helper bodies
open. FDE comparisons exclude the CIE pointer, initial PC and LSDA pointer.

Both task shapes match exactly two of 31 equal-size FDEs. Swapping
either configuration operand or the Arc slot passes the fixed comparison
and fails the reference check. The descriptor control has 20 fixed hits,
only one with these destinations. Every body rejects a low-bit flip at
each byte and both one-byte extent changes. Adding one word to the wait
object changes byte 10 in each task. Direct substitution of the locked
Tokio 1.53.1 TcpListener instead produces 457 bytes per task in this
build. [Offline output](offline.log) retains the failure. This probe
does not exclude other Tokio layouts or build flags.

## Inventory and limits

In the [previous list](../RE-001-node115-connection-captures/), change
only the two outer drop rows from open to relocation-qualified. Their
combined 1,140 bytes have 881 raw and 852 fixed equal bytes. The proposed
node-runtime review set stays at 766 intervals, with 167 raw, 560
relocation-qualified, one placed, three unequal extents and 35 untested.
No registry, total_function_windows or gate edits. The other seven review
sets retain their snapshot limitations. Next resolve the pending
0x2a9dcd0 body and the Arc slow paths at 0x5a8c9f0, 0x5a8ec60 and
0x5a8e230.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone
5.0.7, rustc 1.95.0. The standard library probe emits one optimized object
with overflow checks. The negative control uses the existing locked
foundation-blocking dependency build from the local Cargo cache.

```sh
p=research/work-items/RE-001-node115-outer-connection-drops
for out in work/outer-a work/outer-b; do
    bash "$p/build.sh" "$out" "$out/tokio"
    python3 -B "$p/compare_outer.py" "$out" > "$out/run.log"
    diff -u "$p/offline.log" "$out/run.log"
done
for mode in normal wide tokio_test; do
    cmp "work/outer-a/$mode.o" "work/outer-b/$mode.o"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--write` to the comparison command to regenerate records.json.
