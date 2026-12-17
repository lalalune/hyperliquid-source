# RE-002 #3929 • HTTP error dispatch and the 168 Error and hardfork upcasts

RR04, ELF integration, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `b4817022ae0737c414368847ad8a44fc441a6828`.
Static comparison of data and its consumers. No gate or registry change.

## Question and scope

Which of the [RR04](../RE-002-i3929-rr04-data-and-executable-integration/README.md)
776 RELRO self-references classified by a function at offset 0 or 24
are Rust Error upcasts, and what uses the three repeated seven-entry arrays?
The [io error study](../RE-005-node115-extended-error-slots/README.md)
and [Tokio packet](../RE-002-node115-tokio-error-vtables/README.md) covered
individual tables. This comparison tests the broader relation and follows
the HTTP dispatch path in both directions. Some code, including the outer
Debug body at 0x2e50480, already has registry evidence. This packet measures
the data connections independently and claims no new code coverage.

## Evidence from the locked HTTP build

[offline.log](offline.log) uses original ELF VAs. File offsets are VA for
.rodata, VA minus 0x1000 for .text and VA minus 0x2000 for .data.rel.ro.
The seed catalogue supplies no inferred addresses. In the captured file,
the following seven entries appear in order at each of **0x640e2c8,
0x643bab8 and 0x6453b60**. The slot at base + 8 × tag is R_X86_64_RELATIVE
to the listed Error table. The local http 0.2.12 object has one such
56-byte switch, with seven R_X86_64_64 edges to distinct sections.
Following the compiled edges gives these Debug and Display symbols.
Each Error +40 points to a separate 32-byte Display table at Error −32.

| Tag | Inferred inner error | Error VA | Debug VA | Display VA |
| --- | --- | --- | --- | --- |
| 0 | InvalidStatusCode | 0x6453838 | 0x2e50ba0 | 0x2e50bc0 |
| 1 | InvalidMethod | 0x64538b0 | 0x2e50b60 | 0x2e50b80 |
| 2 | InvalidUri | 0x6453928 | 0x2e506d0 | 0x2e4fae0 |
| 3 | InvalidUriParts | 0x64539a0 | 0x2e50a30 | 0x2e4fb10 |
| 4 | InvalidHeaderName | 0x6453a18 | 0x2e544f0 | 0x2e54510 |
| 5 | InvalidHeaderValue | 0x6453a90 | 0x2e54d80 | 0x2e54da0 |
| 6 | MaxSizeReached | 0x6453b08 | 0x2e549b0 | 0x2e549d0 |

The 20-byte source methods at 0x1734730, 0x2785cf0 and 0x2e505c0 load
the tag byte, index their respective arrays, advance the payload pointer
by one and jump through slot +48. The 23-byte Display at 0x2e505e0 uses
the third array and +32. The 315-byte Debug at 0x2e50480 takes the same
array at displacement field +65 and calls 0x2e54530, which dispatches
through +24. These are complete FDEs. The switch operands differ across
copies and all three arrays resolve to the same seven destinations.

For the two one-byte URI errors, the Debug paths through 0x2e4eed0 and
0x2e4eda0 reach 11 names via lengths at 0x6187e8 and pointers at
0x6453750. Both Display methods reach the parallel messages via
0x618840 and 0x64537a8. Both pairs of 88-byte arrays and every referenced
string compare equal. Both Display tail jumps go through GOT 0x64df720
to FDE 0x167fa70. That callee is outside this build comparison.

## Comparison and controls

The 19 distinct RELRO objects occupy 1,184 raw-equal bytes, including
106 zero pointer slots (336 bytes outside them). The checker additionally
compares relocation positions, follows addends and compares the destination
tables, strings and methods. It verifies 561 distinct referenced string
bytes, plus 176 length bytes. No linked address is inserted into a build.

For 39 distinct complete target FDEs the log gives address, object/section
index, length, raw equal count, masked count, symbol, source and target hex.
The following field records give offset, type (2 PC32, 4 PLT32, 9 GOTPCREL),
source destination, section-relative addend and decoded target address.
Only those four-byte fields are masked. **9 raw matches, 30 equal outside
relocations, 0 unmatched**, 1,553/1,817 raw bytes, all 1,549 unmasked
bytes equal. These are address counts with repeated implementations, not
39 unique source bodies. All seven TypeId shims agree outside the PC32
field but **all seven 16-byte constants differ**. External formatting
references, padding adapter vtable and GOT callees remain open. No claim
of exact crate version, link placement, unwind equivalence or execution.

One codegen unit for http (append `-Ccodegen-units=1` to the Cargo command)
gave 294 and 280 bytes for the two URI Debug functions versus 293 each.
A one-slot shift of 0x643bab8 still yields seven zero words with relocations,
but the last addend 0x43f111 points to rodata. The destination checks reject
this false positive. Further controls change the upcast, Display slot, size
and TypeId method and truncate a shim. Valid tags 0 and 6 and both ends of
each 11-element URI array are included. No invalid enum was executed.

## Broader inference

Of 776 self-references, 168 point back 72 bytes. At 166 the two headers
agree on drop, size and alignment, the Display methods coincide, all
code slots land on FDE starts, and the +56 TypeId and +80 provide shims
match the compiled Error shapes. The log records all 166 pairs (19,920
bytes, 1,710 dynamic relocations) and 76 distinct observed TypeId values.
Each token has a consistent layout. 163 also reproduce the default
description method and message. The other three descriptions remain
unassigned. 0x64be670 and 0x64be950 lack the final method and are excluded.
This identifies a likely ABI for the broader set, without identifying
every concrete type or rebuilding all its methods.

The 166 include the seven HTTP upcasts. Together with 21 separate HTTP
switch edges they account for **187 distinct slots**. Combining with the
571 [tracing](../RE-002-i3929-elf-tracing-metadata/README.md) vtable
pointers leaves 18 of the original 776 outside these families.

## The two exceptions are hardfork upcasts

The 72-byte displacement alone would conflate both with Error. The
[fee history caller study](../RE-011-node115-fee-history-base-fee-params/README.md)
identifies the one-byte EthereumHardfork. The [fork study](../RE-002-i3929-zforks-behavior-emulation/README.md)
gives the 25 tag names. The new result links the two layouts, both
clone operations, their upcasts and the two independently addressed
name tables to an independently authored [Rust probe](fork_probe.rs).

| Inferred receiver | Clone table | Fork table | +24 Any | +32 clone | +48 name | +56 box |
| --- | --- | --- | --- | --- | --- | --- |
| value | 0x64be950 | 0x64be970 | 0x5bd5670 | 0x5bd44c0 | 0x144dcd0 | 0x5bd43c0 |
| reference | 0x64be670 | 0x64be690 | 0x5bd4480 | 0x5bd4490 | 0x5bd4370 | 0x5bd4390 |

Each +40 points to the preceding clone table, whose sole method equals
+32. The clone allocates one or eight bytes respectively. Both +56
methods allocate eight bytes and return the same reference table
0x64be690. Only the reference version dereferences its argument before
storing the pointer. The caller at 0x2a21356 calls +32 and 0x2a2136b
calls 0x2692260, whose 0x2692282 calls +48. The name getters differ by
one indirection. They resolve tags 0 through 24 to the same names, via
0x63f5e08 / 0x45a5d0 and 0x64be870 / 0x940b88. Swapping the value
and reference vtables fails both size and alignment comparisons.

Eight complete FDEs match outside 16 four-byte relocation fields
(214/266 raw, 202/202 outside fields, zero fully raw). Six RELRO objects
match over 592 bytes including 62 zero pointer words, with both 200-byte
length vectors and 189 distinct string bytes equal. The two TypeIds
differ. The compiler emits malloc and handle_alloc_error references.
Target GOT 0x64df480 and 0x64df490 resolve to 0x6355830 and 0x141e251.
Allocator equivalence and the original trait names, lifetime bounds and
source revision remain open. The probe models a static borrow to explain
the boxed pointer. It is a layout hypothesis only.

This accounts for all 168 back-references of distance 72. Removing
these two additional edges from the 18 listed above leaves 16 outside
the three families. Seven of the eight 136-byte cases have prior
[AsyncWrite evidence](../RE-002-node115-hashbrown-async-write-raw/README.md).
Next identify the 96-byte receiver at 0x6452480 excluded there.

## Reproduce

From repository root, Linux x86-64, rustc and cargo 1.95.0, Python 3.12,
pyelftools 0.33. Use the existing h2 tracing harness Cargo.lock and cached
crates. The probe forces a trait object conversion with no target inputs.
The script retains unlinked ThinLTO objects. Neither probe nor the node is run.

```sh
p=research/work-items/RE-002-i3929-elf-http-errors
for d in http-finalA http-finalB; do
    bash "$p/build.sh" "$d"
    python3 "$p/check.py" "work/$d" > "work/$d.report"
    cmp "$p/offline.log" "work/$d.report"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two fresh roots yielded identical probe object hashes and reports.
