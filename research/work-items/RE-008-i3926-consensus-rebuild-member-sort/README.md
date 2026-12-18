# RE-008 #3926: history-member long-sort scratch dependency

Component: consensus. Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `c30b4f3c9aab35aa563c994d3ffc338a6955d6de`.
Initial main reference: `42a0081a4`; final successful fetch reference:
`b2e0fbe83da214435193396931804cbf71e77480`. The intervening consensus change
was a staking proof, with no overlap in the owned crate or selected helpers.
Independent MIT policy implementation; licensed Rust standard-library
instantiation used only as a compiler comparison candidate. Static-only,
o captured binary execution or emulation. No gate or identity credit requested.

## Question and ownership

The previous signer-lookup packet deliberately stops at twenty input members.
This increment resolves the scratch-resource dependency of the long branch,
including its stack/heap boundary and layout-overflow branch. It leaves the
sort algorithm and native allocator bodies open. The owned registered crate is src/node115-execution-order. Its existing public
module list is digest-bound by earlier evidence, so the new Rust implementation
is compiled directly from this packet. No registry or prior evidence changed.

Checked latest main's tree, execution-order changes, the RE-008 ownership
QC-key-projector packet, RE-010 signature-votes identity, consensus identity
batch 14, the seed/question catalogues, and the selected byte-window registry.
The existing packets bind 0x36fe7d0 as a helper but do not recover this policy.
No registered window starts at 0x36fe7d0 or 0x3e33fd0 in the inspected registry.
The seed catalogue has no inferred reference-address seeds. Prior local
commits remain unchanged; this increment does not republish their work.

## Original observations

All addresses are original ELF virtual addresses. The actual FDE at
0x36fe7d0..0x36fe916 covers 326 bytes. `raw.tsv` retains the compact full-helper
instruction listing; `observations.json` retains the FDE, hashes, calls and
local branch edges. Replay decodes the entire FDE and verifies local branch
destinations. LSDA and unwind semantics are not validated.

The producer FDE beginning 0x451f060 compares the collected count with 21 at
0x451f1d5 and branches to the long path at 0x451f1d9. Its call at 0x451f220
uses GOT slot 0x64e9420, R_X86_64_RELATIVE addend 0x36fe7d0. This focused
xref is decoded from the producer's start; it is not a whole-node caller census.

The helper computes `max(min(length, 400000), length - length/2)` at
0x36fe7ed..0x36fe80c. Below 205 requested slots it passes stack storage
at rsp+8 with capacity 204. Otherwise it multiplies the requested count by
20, rejects multiply overflow or a negative signed byte count, then allocates.
The valid heap path passes the requested slot count, not its byte count.
A true flag is passed to 0x3e33fd0 only when length <65. The flag's role is
inferred as eager sorting from the compiler candidate; its value is observed.

Normal and unwind paths both free heap scratch only when the requested count
is at least 205 and the actual capacity is nonzero. They pass capacity*20 and
flags zero to the deallocator. A null allocation branches to the error helper
with alignment argument 1. The zero-byte/dangling-pointer branch is present
in the full helper but unreachable for ordinary lengths in the heap arm.

The complete call inventory binds allocation to 0x6355830, deallocation to
0x635de30, layout/allocation error to 0x141e264, drift sorting to 0x3e33fd0,
and unwind resume to 0x63f0a50. These are address bindings, not proof of the
unrecovered helper bodies or their symbol names.

## Independently authored implementation and comparison

The packet-local `member_scratch.rs` implements `member_sort_plan` with no allocation or pointer
access. It returns stack capacity or heap capacity/byte size and the boolean
passed to the drift helper. Its error represents the observed layout-rejection
branch; it does not model panic ABI, allocation failure, cleanup or sorting.
It is defined on all usize lengths for deterministic arithmetic tests, although
the actual producer selects this helper only for length >=21. A usable native
input slice additionally needs a representable length*20 byte extent. Native
x86-64 widths are the scope; tests require a 64-bit host.

`probe.rs` independently instantiates `[u8;20]::sort` from the pinned Rust
standard library. Two offline `rustc +1.95.0 --edition=2021 -C opt-level=3
-C overflow-checks=yes --emit=obj` builds produce identical object bytes.
The complete compiler driftsort_main is **340 bytes versus 326 target bytes**.
Result: **0/1 raw-equal functions; extent mismatch; no normalization masks**.
No candidate truncation, relocated-byte transplant or aligned-byte credit.
This comparison is a dependency candidate, not first-party implementation bytes.

The report retains every object relocation (symbol, type, addend and offset),
complete body hashes, object hash and target call bindings. The candidate has
Rust allocator/shim/deallocator references where the target uses its separate
allocation slots. The source also retains a minimum-48 scratch expression
before the stack/heap decision. Register allocation and control flow differ;
these differences cannot be repaired by relocating call displacements. Source
drift-sort and error/unwind relocations identify roles but do not establish
callee identity. The actual compiler object remains under ignored work/ and
is rebuilt on every replay; the retained comparison record must match exactly.

## Replay and controls

From repository root on the authorized Linux x86-64 checkout:

```sh
make doctor verify > work/worker10-doctor-verify.log 2>&1
make reproduce > work/worker10-member-sort-reproduce.log 2>&1
bash research/work-items/RE-008-i3926-consensus-rebuild-member-sort/replay.sh
```

Python 3, Capstone 5.0.7, pyelftools and pinned Rust 1.95.0 are required.
No packages or network access are needed. Replay writes build products only to
ignored work/ and the existing crate target directory, never tracked files.
`--record` is a separate author-only mode that creates missing observations;
it never replaces a retained snapshot. Explicit Python checks remain active
under `-O`. Cargo uses offline locked builds and at most two jobs.

Static controls reject 32 one-byte instruction mutations with the input digest
bypassed for the controlled instruction. Additional body-length, body-byte and
binding inequality controls are included. These are static pin controls, not
execution-based semantic equivalence. The Rust tests use a separate u128
arithmetic oracle for 50,000 deterministic cases and explicitly cover 20/21,
64/65, 204/205, 400000, 800000/800001, signed layout capacity and unsigned
multiply overflow. Wrong floor-half, unconditional-cap and stack-boundary
policies are negative controls. Large-length checks allocate no large buffers.

## Results and remaining gaps

`offline.log` records the complete focused replay: debug/release crate and packet-local Rust tests,
static checks under normal Python and `-O`, two-build comparison, and Clippy
with warnings denied. `tools.txt` records repository-check and tool outcomes.
The first Clippy run rejected a doc comment beginning with `>=21` as a Markdown
quote continuation; `initial-clippy.log` preserves the diagnostic. A second run rejected unequal hex digit grouping in a test seed. Both formatting
issues were corrected and the complete replay rerun; no check was suppressed.

Final verification initially rejected the added crate export because the prior
signer-lookup packet pins lib.rs. The export was removed and the new Rust
module and contract tests were moved into this packet; the existing crate is
unchanged. The exact original failure is retained in tools.txt. Integration
requires coordinator-managed renewal of those prior source bindings.

This closes the scratch calculation data dependency only. Whole long-sort
behavior, allocator bodies, exception metadata, caller ownership/lifetimes and
native 56-byte producer identity remain open. The existing twenty-input limit
is unchanged. Full-suite/catalogue checks belong to the coordinator and are
not claimed here. Next: recover and compare the drift helper 0x3e33fd0 with
its actual twenty-byte comparator and scratch contract before extending the
history member projection beyond twenty inputs.
