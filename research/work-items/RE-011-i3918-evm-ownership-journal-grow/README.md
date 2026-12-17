# RE-011 #3918: complete journal-growth wrapper ownership

- Component allocation: evm, storage-load journal boundary; worker 33; MIT.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`, coordinator snapshot
  `refs/remotes/coordinator/w10`. No fetch, target execution or network.
- Claim: complete independently authored Rust wrapper, complete static structural
  correspondence, and source-only boundary tests. Unequal compiled extents;
  **no raw/normalized byte identity, allocator closure or gate change**.

## New gap and prior-result check

The storage-loader packets `RE-011-storage-cache-load-115` and
`RE-011-storage-warm-cold-115` leave journal grow `0x43bc980` as a stub.
The transient transfer-frame packet observes its call but does not reconstruct
this wrapper. Searches of current source, tests, byte-windows and packet READMEs
found no Rust implementation/comparison for this address. Shared finish-grow
`0x43bd550` has other research; that callee is not claimed here. The wrapper is
a generic Vec specialization connected to EVM by a concrete call edge, not
proven proprietary EVM source. Alt-chain shared files are excluded.
The EVM catalogue identifies the component; the seed catalogue binds #115 and
has no candidate addresses. No inventory/literal interpretation is changed.

The previous worker-33 entry packet from commit
`e92f7ea1d36ad98cf4a0c6f28b0db8f277c3f6d5` is absent from this snapshot.
Its ten original files were preserved verbatim under ignored
`work/worker33-prior-entry`, and its default replay was invoked with only its
repository ROOT rebound to the current checkout (the copied location otherwise
changes its relative root). It passed 22,816 cases, eight compiled controls,
six structural controls and unchanged retained results/disassembly. This is a
snapshot omission, not observed target/comparator drift. No prior packet is
rewritten or duplicate entry-helper credit requested. `prior-replay.log` retains
the result. The saved commit remains the source of its original raw evidence.

## Original evidence and complete comparison

Addresses are original ELF VAs, section-mapped to file offsets. Actual decoded
FDE: `[0x43bc980,0x43bc9e4)`, 100 bytes, 27 instructions, no LSDA.
Its only conditional edge is `0x43bc9be -> 0x43bc9d4`; the fallthrough returns
at `0x43bc9d3`. The complete small target and source bodies, bytes included,
are in `disassembly.txt`; hashes, FDE, call identities and original object
relocations are in `results.json`. No whole-node dumps are copied.

The fallible storage loader calls at `0x433c521` through RELATIVE slot
`0x64e68e8 -> 0x43bc980`. The wrapper directly calls `0x43bd550` at
`0x43bc9b5`. Its failure call at `0x43bc9de` uses RELATIVE slot
`0x64df498 -> 0x141e264`. Names `finish_grow` and `grow_error` are inferred ABI
roles. Their implementations, allocation preservation and panic behavior are
explicit external assumptions, not reconstructed here.

`grow.rs` produces a complete 96-byte, 26-instruction symbol. The comparator
accounts for every instruction in both extents, including both complete return
paths and both calls. Differences are narrowly checked, not arbitrary masks:

- Target finish-grow is direct; source uses a GOT relocation. The source
  relocation is checked as `R_X86_64_GOTPCREL finish_grow - 4`; the target direct
  destination is checked as `0x43bd550`. The error-call relocation is separately
  bound to the target's observed error slot and destination.
- Source hoists the result's first payload load between the tag comparison and
  branch. MOV preserves the comparison flags; both paths need that payload.
  Target loads it after the branch into RAX on success and RDI on failure.
  Source uses RDI on both paths. Success stores the same word at journal+8;
  failure passes the same word as the first error argument.
- Branch displacements differ with layout; each destination is checked against
  its actual error block. All other instructions compare exactly.

This is a bounded structural equivalence argument under the ABI assumptions,
not a general machine-code equivalence theorem. No captured CFG is executed
or emulated. There are no byte transplants, synthetic assembly or size truncation.
The cold annotation is a source code-generation choice, not a recovered attribute.

## Ownership contract and boundaries

The header is capacity at +0, pointer at +8, length at +16. The wrapper computes
`max((capacity * 2) mod 2^64, 4)`, then calls finish-grow with old capacity,
old pointer, new capacity, alignment 8 and stride 88. There is no local length
check: the caller's capacity-exhausted condition is a separate obligation.
For valid allocations, capacities above `floor((2^63-1)/88)` are inadmissible;
the harness also checks oversized integers solely to characterize the wrapper's
wrapping arithmetic. Those cases are not valid Vec states or successful real
allocations.

The helper result is a 32-bit tag at +0 and payload words at +8/+16. Exactly tag
1 branches to the nonreturning handler; other tags take success (tags other than
0/1 are local branch controls, not valid helper enum promises). Success loads
only +8, publishes pointer first and capacity second, and leaves length and
adjacent guards untouched. Failure loads +8/+16 and calls the handler before
any journal-header write. The authored implementation reads individual initialized
fields, never assumes the whole success result is initialized. It neither reads
nor drops journal elements; preserving their contents during reallocation is
the finish-grow callee's still-open obligation. A nonreturning handler is assumed.

## Replay and controls

From repository root (no arguments, no tracked-file writes):

```sh
python3 research/work-items/RE-011-i3918-evm-ownership-journal-grow/replay.py
sha256sum -c research/work-items/RE-011-i3918-evm-ownership-journal-grow/MANIFEST.sha256
```

Requires Python 3, Capstone 5.0.7, pyelftools and rustc 1.95.0. Builds are
sequential, `rustc --edition=2024 -O -C codegen-units=1`, with temporary paths
remapped to `journal-packet`; object builds add `--crate-type=lib --emit=obj`.
Two independent temporary builds must produce identical objects and executables.
Temporary output goes under ignored work/ and is removed. `--record` explicitly
regenerates the two retained comparison files; default replay compares them.
No Cargo graph or downloaded dependencies are introduced.

A Python integer oracle independently calculates the requested capacity and
expected header/error outputs. The Rust boundary fixture checks all six helper
arguments and the unchanged guarded header at helper entry. On failure it
checks the unchanged header again and both error arguments, prints the outcome,
and exits without returning. Success checks guard and length preservation.
Pointer words are synthetic tokens; no payload pointer is dereferenced. This
is an exact wrapper boundary test, not an allocator simulation or target run.
Cases include capacities 0..64, neighbors of all powers of two through bit 63,
maximum words and valid-allocation size limits, zero/equal/maximal lengths,
two pointer tokens, success tags 0/2/u32::MAX and isolated tag-1 failures.

Eight same-extent authored-object corruptions must fail the static comparator:
minimum, alignment, stride, tag, branch polarity, pointer destination, capacity
source and error second-word offset. Eight separately compiled Rust mutations
must fail both comparison and source-only tests: minimum, alignment, stride,
tag, error-argument order, premature failure publication, length clobber and pointer clobber. Controls run
after target authentication; whole-file digest rejection alone does not count.
Exact case counts, input/output hashes and witnesses are in `results.json`.

## Verification and limitations

`make -j2 doctor verify` was run with full output in
`work/worker33-doctor-verify.log`. Doctor completed; verify authenticated the
artifact/signature and imported files, then **failed** at the existing packet
file digest mismatch `src/clearinghouse/src/margin_tiers.rs`. The failure is
retained in `baseline-failure.log`; the unrelated file is untouched. No bypass
or full-suite success is claimed. Full suite/catalogue remain coordinator-owned.
No inventory/literal change: `make reproduce` is not applicable.

`checks.log` records focused default replay, manifest validation and diff check.
The first attempted static replay failed after replacing a whole-result read
with fieldwise reads: rustc moved the common payload load after CMP rather
than before it. `initial-failure.log` preserves this failure; the comparator
now checks the actual fieldwise-read instruction placement explicitly.

Remaining gaps: finish-grow allocation/error internals, journal payload transfer,
error-handler closure, all other callers, unwind integration, original source
identity, and whole-component/ELF identity. No gate or byte-window registration
requested. Next compare the EVM journal's full allocation closure against this
wrapper's no-publication-on-failure and 88-byte element contract.
