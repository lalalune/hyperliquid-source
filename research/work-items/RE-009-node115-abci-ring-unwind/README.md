# RE-009 #3923 | History collection unwind paths at 0x237aad0

Component abci. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs. Reference is the sibling
[history promotion probe](../RE-009-node115-abci-history-promote/README.md).
Reference commit 5d9d84b7d6. Nine distinct dependency functions across builds. No new registry entries or gate changes.

## Why the earlier release functions differ

The [earlier collector](../RE-009-node115-abci-history-promote/collect.rs)
reproduces the collector bytes but passes a pointer to a 72-byte value
to the release call. In that build the deque drop adds eight to RDI
at +0x59 before its first call at +0x7d. The vector drop uses
`lea rdi,[rbx+8]` at +0x16 before its first call at +0x2d.
In #115 the deque passes the row start at 0x24feddd. The vector
moves RBX to RDI at 0x22ffd39 before the call at 0x22ffd4d.
Both advance by 80. The tuple deque drop is 294 bytes and fails
the extent check. The tuple vector drop has the right length and
fails comparison outside the relocation fields.

[row.rs](row.rs) instead groups the key with the value for destruction.
It models an opaque potentially unwinding call on the entire row.
The second consumer reverses its collected output to keep the shared
collection specialization available. The field types, partition and
source organization are hypotheses. The row footprint and pointer
arithmetic have independent instruction evidence.

## Results

Two builds of a single probe give these complete STT_FUNC and FDE pairs.
The verifier follows the exact reference symbols before removing LLVM
suffixes for reporting. The only excluded text bytes are four-byte
PLT32 or GOTPCREL fields from the object RELA sections.

| FDE start | Function | Raw equal | Outside RELA | FDE | LSDA bytes |
|---|---|---:|---:|---|---:|
| 0x237aad0 | Ring collector | 1054/1108 | 1052/1052 | 0x10fedc0 | 40 |
| 0x24fed70 | Deque drop | 226/262 | 226/226 | 0x111c610 | 48 |
| 0x22ffd20 | Partial Vec drop | 168/192 | 168/168 | 0x10f14a4 | 28 |
| 0x24b1570 | Second slice guard | 84/100 | 84/84 | 0x1115b0c | 24 |

The collector reaches the deque drop at 0x237ae55 and 0x237aecb
and the vector drop at 0x237aeb8. The first-slice unwind reaches
the guard at 0x24fee5d. The checker resolves the personality, CIE,
code and LSDA addresses before comparing each frame program and
all four exception tables. The object bodies, field records, calls
and controls are in [compiled.json](compiled.json). No vtable or
literal references were observed.

Six calls in the deque and its guard reach 0x24aaaa0. Both vector
calls reach 0x22fbda0. They map to the same six-byte release stub
in this build, so a single linked placement would be wrong.
The [independent pair comparison](../RE-009-node115-abci-history-pair-cleanup/README.md)
reproduces them in different builds and distinguishes the first
relocation at +27 versus +40. The four-unit probe stops at the release stub.

## Resolving the two copies

A separate five-unit build uses the field layouts of the
[bulk probe](../RE-009-node115-abci-history-bulk/bulk.rs). The verifier
renames Entry to History and adds a repr(C) row containing the key,
marker, Rows and member tree, together with the consumers from row.rs.
Compiler-generated drop glue now replaces the stub. Both pair drops and
all three release helpers match in the same build. The three helpers
retain the exact unlinked bytes of the first experiment.

The vector uses a local symbol with its first field at +40, matching
0x22fbda0 (195/216 raw). The deque and guard use a promoted copy of
that symbol with its first field at +27, matching 0x24aaaa0 (192/216
raw). The verifier follows each object reference by exact name,
including the LLVM suffix, before shortening names for storage.
Both match at all 192 positions outside six fields, including the
opposite branch layouts. Each rejects the other's body. Their frame
programs and 32-byte exception tables also agree.

The five-unit collector is only 709 bytes. Its symbol references
identify the vector and deque candidates but the collector earns no
match in that build. The calls to 0x246e590, 0x246e3a0 and 0x2447f90
are bound by symbol role only in this configuration.

## One build for the eight cleanup functions

A second five-unit build omits the two BTreeMap end operations and
the standalone History drop from the live consumers. All five cleanup
functions above retain their unlinked bytes. Starting from the deque
and vector references, following each symbol including its promotion
suffix now reaches three additional complete functions in this build.

| FDE start | Role inferred from Rust | Raw equal | Outside RELA | LSDA bytes |
|---|---|---:|---:|---:|
| 0x246e590 | Row tree drop | 825/849 | 825/825 | 16 |
| 0x246e3a0 | Membership tree cleanup | 135/139 | 135/135 | none |
| 0x2447f90 | Membership iterator dying_next | 906/938 | 906/906 | 20 |

Both pair copies call the same three symbols. At +0xa7 and +0xc6
their fields refer to the iterator and its cleanup respectively.
The cleanup also calls that iterator through its only field at +0x77.
The two tree-drop functions have distinct value layouts. The iterator
and row tree both reference navigate.rs at 600:48 (0x642fba8).
The iterator also references 198:39 (0x642fc20). The checker compares
the complete Location contents including the relocated file paths.

Of eight selected cleanup bodies, zero are raw equal and eight qualify
outside RELA (2,731/2,912 raw and 2,728/2,728 outside RELA). The seven
exception tables and all eight frame programs match. CIE, FDE and LSDA
address fields are resolved separately using the entry-cleanup and bulk
checkers. No new credit for previously registered helpers.

For each of 46 RELA fields the verifier computes S + A - P at the
proposed #115 addresses. S is the assigned function, PLT entry, constant
or GOT slot, A is the object addend and P is the field VA. All 46
predictions match the signed displacements. Moving each destination by
one byte fails. The PLT entry is 0x63f0a50 for _Unwind_Resume. GOT
slots 0x64df4a0, 0x64df4c0 and 0x64df830 resolve to sdallocx,
panic_in_cleanup and unwrap_failed respectively. The placements use
observed #115 addresses and independently checked symbol roles.
This tests their consistency without claiming independent linker layout.

The second owned collector is only 697 bytes. Both short parents are
retained as controls. The four-unit collector and the eight-function
release build do not establish a single build of the whole path.
Allocator, panic and unwind implementations and original types remain
open. Next isolate the allocation error cleanup in the four-unit
owned build and test whether it can inline the iterator release
while retaining distinct pair copies.

## Reproduction

Linux x86-64, Python 3.12, Capstone 5.0.7. Run from repository root.

```sh
D=research/work-items/RE-009-node115-abci-ring-unwind
python3 -B "$D/verify.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

The checker inserts row.rs and the two consumers into a temporary copy
of collect.rs. It invokes rustc +1.95.0 --edition=2024 -Copt-level=3
-Coverflow-checks=yes -Awarnings -Clto=thin -Ccodegen-units=4
--crate-name=p -Csymbol-mangling-version=v0 --target=x86_64-unknown-linux-gnu
--emit=obj --out-dir <temporary> ring.rs. The full layout uses the same flags with five units and owned.rs.
No Cargo dependencies or captured execution. [offline.log](offline.log) includes the earlier
tuple control and the 1,105- and 697-byte collector failures with
three and five units. Each body rejects opcode corruption. Changing
any of the 33 displacements changes its decoded destination.
