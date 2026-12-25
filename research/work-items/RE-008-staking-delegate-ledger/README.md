# RE-008 #3928 · TokenDelegate calls the compiled staking method

Staking, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main 17b489b508. Scope is the call at 0x2c68cdc and the
compatibility of the independently reconstructed caller and ledger.
All addresses are ELF virtual addresses. Ranges have exclusive ends.

The [standalone caller](../RE-008-staking-token-delegate/) from 9f312db662
passed a value to an external Rust function with a mutable 776-byte,
alignment-one state prefix. [Batch 20](../RE-008-node115-staking-identity-batch-20/)
compiled a method taking a reference to a different request type and
784 bytes of state. A separate minimum sat immediately after the prefix.
Using that prefix as a reference to the whole state would leave the
callee's last eight bytes outside its declared argument.

## Observations

The callers at 0x2c063da and 0x23854b0 reach 0x2c68bb0. At 0x2c68c5a
the handler places exchange +0xd88 in RSI. At 0x2c68ccf and 0x2c68cd4
it takes addresses of RSP+0x20 and RSP+0x90 for RDI and RDX. The 112-byte
result ends where the request begins. At 0x2c68cdc the instruction
`ff 15 8e f1 87 03` calls through slot 0x64e7e70. Its RELATIVE addend
is 0x3c34fd0. On return, 0x2c68ce2 compares the result tag with 0x1a2.

| Request field (inferred) | RDX offset | Caller store VA | Ledger use VA |
|---|---:|---|---|
| Mode | 0 | 0x2c68cbf | 0x3c35020 |
| Payload | 8 | 0x2c68cc7 | 0x3c35028 |
| Amount | 16 | 0x2c68cb7 | 0x3c35017 |
| Clock | 24 | 0x2c68c6d and 0x2c68c78 | 0x3c3515c |
| User | 36 | 0x2c68c8c and 0x2c68c99 | 0x3c34ff7 and 0x3c34fed |
| Validator | 56 | 0x2c68ca4 and 0x2c68cb0 | 0x3c35007 and 0x3c35010 |
| Chain | 76 | 0x2c68c80 | 0x3c34fe9 |

Kind zero reaches 0x2c68c4e with zero in EAX and sets ECX to 2.
Kind one uses a checked minimum with tag zero. Other byte values
reach 0x2c68c55 with the zero-extended kind from 0x2c68bf4 still
in EAX and set ECX to 1. The stores above write both full words.
At 0x3c35168 the ledger compares the tag with 2. The equal branch
tests the payload's low bit at 0x3c3517c. Nothing here establishes
a business meaning for the second word in the unchecked case.

## Implementation and comparison

caller.rs uses the actual method and types exported by the patched MIT
batch-20 probe. ledger.patch exposes the fields, changes the declaration
order, retains the unchecked word, adds two error tags and delegates
destruction to a contract. The ledger method body is untouched.
Compile-time layout assertions and the call and definition IR in records.json
check the 112/16 return, 784/8 mutable state and 80/8 read-only request
(size/alignment). The mutable reference covers the minimum at state +0x308
through the shared State type. The exchange offset is checked too.

The original object has an undefined change_delegation. The partial link
resolves it from the very rlib used to compile the caller. The relocation
at 0x2c68cde must name that definition's exact section. Both unplaced
functions still agree byte for byte with the previous standalone outputs.
The six search functions are cross-checks reached through ledger relocations.
Each has its own linked definition. Repeated calls to the same definition
count once. No new window, twin credit or gate change.

| FDE | Bytes | Raw equal bytes | Outside fields | Fields |
|---|---:|---:|---:|---:|
| 0x2c68bb0..0x2c68e80 | 720 | 693 | 692 | 7 |
| 0x3c34fd0..0x3c35a0e | 2622 | 2553 | 2538 | 21 |
| Six ledger searches (records.json) | 2401 | 2313 | 2313 | 22 |
| Total | 5743 | 5559 | 5543 | 50 |

In this first build, zero raw-equal functions, eight relocation-qualified
and zero unmatched in this selected comparison. Every PC32, PLT32 or GOTPCREL field is a zero
four-byte operand with addend -4. The verifier checks the instruction
and destination and places S + A - P, using the slot for GOT references.
All 5743 placed bytes match. bodies.bin concatenates the unplaced compiler
outputs in record order. The import check includes memcmp at 0x64dfb50
and all four Rust slot values. The clock literal at 0x459058 is 31557600.0.
No vtable edge appears in these functions. All eight CIEs match and
none has LSDA. The ledger CFI has four extra trailing DW_CFA_nop bytes.
Reversing link order adds four to the caller too, with unchanged code.

## Controls and limits

Changing both sides to pass by value preserves all eight comparisons,
although the IR gains dead_on_return. Ownership cannot be recovered from
this match. Removing the unchecked payload preserves the ledger but
grows the caller to 723 bytes. Explicitly storing zero also gives 723.
A repr(C) request with identical offsets gives 716. Default branch folding
gives 718. Inclusive expiry keeps 720 but differs at offsets 671, 684
and 697. Eleven object mutations cover both functions, the call opcode,
relocation field position, addend, type and redirection to registration.
All are rejected, as are one-byte shifts of all 50 recorded destinations.

## One build with the error destructor

The first build has a 6-byte drop thunk against 842 bytes and a
207-byte lookup with three branch bytes different. full.sh adds the
[locked error model](../RE-001-i3925-vaults-error-drop/) to the ledger
crate, uses its aligned Error in both crates, and takes the addresses
of the map method and two drop functions as in the
[drop experiment](../RE-008-staking-delegate-link/). The caller still
calls the ledger method through the same Rust types. The additional
four definitions now agree simultaneously with the eight above.

| Additional FDE | Bytes | Raw equal bytes | Outside fields | Fields |
|---|---:|---:|---:|---:|
| 0x243c970..0x243ca3f | 207 | 203 | 203 | 1 |
| 0x2c94f00..0x2c9524a | 842 | 788 | 778 | 16 |
| 0x2c96c90..0x2c96d61 | 209 | 189 | 189 | 5 |
| 0x2ca2460..0x2ca2542 | 226 | 210 | 210 | 4 |
| All twelve in combined.o | 7227 | 6949 | 6923 | 76 |

The second build gives 12 relocation-qualified, zero raw-equal and zero
unmatched in that selection. The raw compiler slices for the additional
four equal the earlier drop packet's bodies.bin at offsets 720, 927,
1769 and 1978. Each call must resolve to its actual compiled section.
The verifier checks the additional CIEs, CFI and three LSDAs and all
225 table cells at 0x60b06c. Four PC32 references to the table use
addends -4, 620, 724 and 868. Other code fields use -4. The 900 bytes
of placed table data agree separately. The ledger's four extra CFI
padding bytes remain. No double counting across builds.

The two ThinLTO invocations differ in branch folding. Both must yield
identical post-optimization bitcode for all nine ledger units and six
caller units. GNU ld -r links each complete unit once, using disabled
branch folding only for caller unit 2. Default folding gives 718 bytes
there. This establishes a compatible code generation experiment.
Original flags, original types, opaque error fields, the remaining
allocator and unwind graph, indirect vtables and final linkage remain
open. Eight direct ledger contracts still differ at their own extents,
including account entry, delegate and undelegate. records.json retains
each failure separately. Registration, exemption and deadline remain
external. Next resolve the registration argument from this caller's
shared State and compare its timestamp result on both sides.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), GNU ld 2.42,
patch, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. Run at the
repository root with fresh work directories. The first build uses the sysroot alone. The full build uses Cargo
1.95.0 offline with the error packet’s lockfile and vendored dependencies.
Both scripts record all flags. Static parsing and compilation
only. No node code or generated program runs.

```sh
p=research/work-items/RE-008-staking-delegate-ledger
for i in a b; do
  bash "$p/build.sh" "delegate-ledger-$i"
  bash "$p/full.sh" "delegate-ledger-$i"
done
python3 -B "$p/verify.py" work/delegate-ledger-{a,b} > work/delegate-ledger.log
cmp "$p/offline.log" work/delegate-ledger.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
