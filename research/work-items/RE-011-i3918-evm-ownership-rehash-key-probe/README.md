# RE-011 #3918: storage rehash key ownership and probe compatibility

- Component: evm; worker 33; new independently authored MIT evidence only.
- Target: Linux x86-64 hl-node #115, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Base: 3613bd136fe0c56667bbdbd73964f808e094393d.
- Freshness: successful git fetch origin main; inspected a3b36188d and its
  changed paths against HEAD. No checkout, merge, rebase, pull or push.
- Claim: static expression identity and bounded arithmetic evidence; function
  and field names are inferred. No captured code execution or CFG emulation.

## Gap and overlap

The preceding RE-011-i3918-evm-ownership-slot-reserve packet proves all 104
bytes survive movement, but explicitly leaves probe selection open. The loader
packets stop at reserve. RE-011-warm-table-growth-115 already covers shared
allocation and different 64-byte address/32-byte set layouts. Its address-key
expression cannot establish this 104-byte storage-row relationship.
Searches of packet READMEs for the reserve and mixing addresses found no proof
of these two storage rehash slices. Fetched-main changed paths include no new
EVM packet beyond the preceding packet. The seed catalogue binds #115 and has
no candidates. No inventory or literal interpretation was changed.

**New result:** lookup, growth and in-place re-seating derive exactly the same
expression from the row's first 32 bytes and the same seeds, leaving its 72
value/metadata/padding bytes out of bucket selection. The probe recurrence,
h2 extraction and relative-group shortcut agree with lookup. This closes the
key/seed compatibility obligation left by the movement packet, not all reserve
correctness or complete component identity.

## Evidence and boundaries

Original ELF VAs, exclusive ends; sections map VAs to file offsets. Both full
bodies have decoded FDEs, body digests and direct branch edges in observations:
entry 0x3ed6d80..0x3ed6edc, reserve 0x3ee1680..0x3ee1cb6.
All direct edges land on decoded instructions. The selected disassembly
retains only relevant bytes, not whole dumps.

| Operation | Mixing slice | Source |
| --- | --- | --- |
| Lookup | 0x3ed6d88..0x3ed6dba | argument key +0,+8,+16,+24; table seed +32 |
| Growth | 0x3ee177e..0x3ee17ae | ctrl -104*(index+1), same four offsets |
| Compaction | 0x3ee1990..0x3ee19b9 | ctrl -104*(index+1), same four offsets |

Let F(a,b) = low64(a*b) XOR high64(a*b), unsigned 128-bit product.
All three lifted expression trees equal
F(F(k1 XOR global, k0 XOR seed) XOR k2, k3 XOR global).
The lifter supports only encountered 64-bit mov/xor/mul forms, requires known
memory loads, rejects memory writes, and normalizes only commutative operand
order. It never substitutes concrete payloads or drops either product half.
Equality holds for every key/seed value under the slice entry bindings.
This is compatibility analysis, not a cryptographic claim.

Call 0x3ed6ece resolves through RELATIVE slot 0x64e7028 to reserve.
Its rdx is table+32. Reserve saves that pointer in r12 at 0x3ee169b, loads
its value into r9 at 0x3ee1723 for growth and rcx at 0x3ee196e for compaction.
The checker finds no seed-register write or call in either re-seat loop.
The swap back-edge 0x3ee1b0d -> 0x3ee1990 re-reads the newly swapped-in key;
it does not reuse the previous row's hash. The global pointer comes through
RELATIVE slot 0x64dfa78 -> 0x64ffe90, whose section is NOBITS. Its runtime
value is unknown; the proof uses an unconstrained symbolic word.

All paths use h2 = hash >> 57. Probe positions follow
p_j = (hash + 16*j*(j+1)/2) & mask: increments 16,32,48,etc.
Lookup adds the prior stride then 16; reserve initializes its stride to 16.
For B=2^k >=16, the first B/16 positions cover every bucket in disjoint groups.
Proof: T_j=T_i modulo N=B/16 requires (j-i)*(j+i+1) divisible by 2N.
The factors have opposite parity; for distinct i,j in [0,N), neither possible
even factor is divisible by 2N. Thus triangular offsets permute N groups.
An unaligned starting position still partitions the circular table into
groups of 16. B=4,8 fit in one group, subject to the small-table wrap fix.
This proves probe coverage, not termination of the entire re-seat/swap process.

The shortcut 0x3ee19ee..0x3ee1a0a tests
(((old-p0) XOR (new-p0)) & mask) < 16: equality of relative group indices,
not absolute bucket groups. Lookup tests all h2 candidates and full keys
before testing EMPTY at 0x3ed6e50. Keeping an entry in its relative group
therefore preserves this local lookup obligation even if an earlier byte
in that group is EMPTY. This does not prove the global invariant about
empties in earlier probe groups.

Control mirror placement is ((i-16)&mask)+16: for B>=16 and i<16 this is
B+i; for B<16 it is 16+i; for remaining indices it aliases i. Actual mirror
store instructions are pinned in observations.

## Reproduce and controls

From /home/user/jobs/6:

    make doctor verify >work/worker33/doctor-verify.log 2>&1
    python3 research/work-items/RE-011-i3918-evm-ownership-rehash-key-probe/check.py
    sha256sum -c research/work-items/RE-011-i3918-evm-ownership-rehash-key-probe/MANIFEST.sha256

The --record option regenerates observations and selected raw output; default
mode compares them byte-for-byte after authenticating the whole ELF.
Tool versions and exact check outcomes are retained in checks.log.

Passed: three symbolic identities; 25 controls changing each symbolic memory
source, replacing multiply high halves with low halves, or changing the seed;
6,140 probe starts across B=4,8,16,32,64,128,256,512,1024,4096;
2,399,652 same-group cases (exhaustive triples through B=128, selected boundary
triples above); counterexamples to absolute-group and wrong-mirror formulas.
Controls apply after input authentication, not merely whole-file digest checks.
No normalized machine-code comparison, Rust implementation, build equivalence
or runtime differential claim is made.

Original failures retained: the first arithmetic test wrongly expected B+i
for small-table mirrors and failed at B=4. Corrected to 16+i. A subsequent
editing mistake raised NameError before checks ran; corrected. A local heredoc
failed with "no space left on device" before remote execution; single-argument
./run commands remained usable. None of these failures counts as validation.

## Assumptions and remaining gaps

Assume valid power-of-two tables, nonaliasing header/control/payload regions,
consistent item count, and stable global seed during the operation. Pointer
arithmetic uses the established reverse 104-byte stride; numeric address
labels only bind loads, not real allocations. SysV callee-save behavior is
assumed at existing allocator/mirror-copy boundaries. The previous packet
supplies payload movement; this packet does not reprove it.

No gates requested. Allocation implementation, global seed initialization,
control initialization and mirror-copy callee closure, full re-seat termination,
malformed-state behavior, whole-function Rust reconstruction and whole-component
identity remain unproved. Next resolve the full control-state invariant across
swaps and empty-slot moves, especially EMPTY in earlier probe groups.
Full suite/catalogue integration remains coordinator-owned.
