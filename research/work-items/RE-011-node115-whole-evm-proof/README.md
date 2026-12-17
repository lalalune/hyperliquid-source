# RE-011 #3918 · #115 HyperEVM RETURN and REVERT dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b7afab26968638c5f50e58fd5f8796fe725a398a. Static offline analysis only.

## Registration candidates

| Opcode | Half-open FDEs | Rust symbol | PLT32 field | Tail destinations in order |
|---|---|---|---|---|
| f3 | 4335960..4335971, 546c1b0..546c1c1 | op_return | +13 | 43354c0, 546bd10 |
| fd | 4335ad0..4335aed, 546c310..546c32d | op_revert | +22 | 43354c0, 546bd10 |

Addresses are hex. Four disjoint revm-interpreter dependency candidates total
92 bytes. The independent Rust compiler output matches 76 bytes before linking.
Resolve only the object's four R_X86_64_PLT32 fields using S + A - P with
A = -4 and the indicated helper placements. All 92 bytes then agree without
masking. The two RETURN placements have identical bytes. Count two compiler
bodies and four placements. No registry or gate change.

## Observations and attribution

The verifier decodes .eh_frame from the ELF and disassembles from each consumer
FDE start. At 434571c, 433edfc and 4f00fe2 the code passes a RIP-relative
source, stack destination and 2048 bytes to imported memcpy. Every eight-byte
slot has an R_X86_64_RELATIVE relocation to a text FDE start. Catalogue ADD,
JUMP and PC rebuilds independently anchor indices 01, 56 and 58. Slots f3
and fd select the four bodies above. This proves template consumption.
Later runtime replacement of entries remains possible.

The handlers advance argument two by 0x250 and supply 2 or 16 in edx.
REVERT returns 0x2b when the unsigned byte at argument one +0x1a9 is below
4. Both helpers preserve edx in ebp and have two stores of bpl at +0x110.
Location pointers resolve to revm-interpreter interpreter_types.rs line 142
and interpreter/shared_memory.rs line 228. These signals support interpreting
the offsets as a memory subobject and a fork selector. Names and opaque C
ABI types in dispatch.rs are modeling choices. The live src/evm/src/interpreter.rs
groups f3/fd as success/revert with memory output. Its modern-fork path
does not establish the machine-level threshold or helper identity.

At this base the catalogue has 276 component and 795 dependency windows
under evm. The older mapped packet's 1,064 count predates this snapshot.
Deduplicating the three copied tables by address yields a separate bounded
set of 318 handlers. Exact extent, digest and relocation-qualified catalogue
checks find 174 evm (14,956 bytes) and 57 foundation (10,536 bytes). Of
87 open (54,695 bytes), 13 are bracketed residuals including both RETURNs,
74 are outside the mapped inventory including both REVERTs. After these
four candidates 83 handlers (54,603 bytes) still need comparisons in this
set. This set neither assigns exclusive ownership nor bounds the module.

## Closure limits

The 1,058-byte exit helpers differ in address fields. Peer diagnostics in
offline.log exclude only differing four-byte RIP displacements and direct
call immediates, listing every unequal resolved address. They identify
separate callback vectors, separate Location records for the same source
site and separate 132-byte cleanup routines. Slot zero points back to a
30-byte constructor referencing its own vector. The cleanup routines both
pass +0x48 to GOT 64e4fa8 on the last-reference edges in normal and unwind
code. This binds the earlier code-object-prep drop stub 5bde820 to these
paths. Its 273-byte FDE checks +0x78, references the invalid Once state
diagnostic and std futex.rs line 91, and decrements +8 on both paths.
An Arc-like release is inferred. Concrete payload types remain open.

Peer comparisons give no rebuild credit. Exit helpers, indirect callback
selection, cleanup, drop and transitive callees still need independent
closure. No claim covers all private forks, database adapters, transaction
execution, hashing, code outside unwind ranges or whole-ELF identity.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on initial checkout
ada01a799 before Boat fast-forwarded. Packet replay uses Python 3.12,
Capstone 5.0.7, pyelftools 0.32 and rustc +1.95.0 (59807616e, LLVM 22.1.2)
with --crate-type lib -O --emit=obj -C relocation-model=static.
From the repository root on the tested catalogue snapshot run

```sh
P=research/work-items/RE-011-node115-whole-evm-proof
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py" > work/whole-evm-replay.log
diff -u "$P/offline.log" work/whole-evm-replay.log
```

Proof of change: offline.log preserves the unhinted REVERT mismatch
(PLT32 at +25 with inverted branch layout), the successful cold-path
build, and rejection of a flipped displacement byte in each real target
body plus substitution of the fd relocation for f3 in memory. Catalogue
counts are snapshot-dependent. The captured executable is never run.
