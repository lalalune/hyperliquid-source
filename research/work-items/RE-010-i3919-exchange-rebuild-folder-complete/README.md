# RE-010 #3919: funding serial-folder completion ownership

Component: exchange; Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `b659f4b9efc79b7f76fd80ae79360d08b696bdea` (coordinator/w10).
Independent MIT Rust; static binary inspection only. No target execution,
network, imported source, shared registry changes or gate request.

## Gap and prior-packet drift

The previous mapper commit `f002434a9c0becd55fc576ab4c38c84bf3766908`
is absent from this coordinator snapshot. Its original README, Rust source,
report and both full-body byte records are preserved verbatim in `prior/`.
Replay compares its target bytes and rebuilds its original Rust, checking both
against the original records. This is preservation/drift checking, not new
mapper recovery credit. It retains its 980-versus-1,140-byte mismatch.

The new function is the mapper's **following** call, the complete finalizer
`0x35c3610..0x35c3706`. Existing `serial-collection` observed one successful
vector transfer, but did not reconstruct or compare the complete function.
The catalogue has a foundation/dependency candidate
`node115-i3929-hse-35c3610` with equal 246-byte extents but explicitly unmatched.
This packet does not replace, relabel or claim first-party ownership of that
Rayon helper. It supplies an independently authored, funding-layout-specific
complete function, ownership controls, and a separate compiler comparison.
The exchange component lists the funding settlement crate; seed-candidates
contains no inferred seed establishing this function. No literal or inventory
interpretation changed, so `make reproduce` is not applicable.

## Original evidence

All addresses are unrebased ELF VAs. Replay authenticates the complete artifact,
reads PT_LOAD mappings and actual `.eh_frame` FDEs, and decodes the complete
246-byte extent. The caller FDE is `0x3ebf5a0..0x3ebf866`, with the direct
xref **`0x3ebf640 -> 0x35c3610`**. This is immediately after the mapper call
at `0x3ebf619`; prior evidence owns that mapper. `observations.tsv` retains
selected instructions and bytes; `report.json` retains every branch and call.

Observed contracts:

- Input vector length at +16 selects the branch, independently of capacity.
- Nonempty input allocates 40 bytes, transfers all three vector words without
  copying rows, zeroes the two links at node +24/+32, and returns equal head
  and tail pointers with list length one. This is chunk count, not row count.
- Empty input returns a zero list header. A reserved allocation is released
  with size `capacity * 104`, flags zero; capacity zero skips release.
- The allocation-null path passes alignment 8 and size 40 to the error helper.
  Landing pads call node cleanup `0x4533d50`, list cleanup `0x4591e30`, and
  `_Unwind_Resume` at `0x63f0a50`. Two additional cleanup-panic call sites remain
  in the complete target extent. These paths are retained, not clipped away.

Inferences: `LinkedList<Vec<Row>>` is supported by the allocation, three-word
list result, two zero links and existing published-dependency candidate.
Original nominal row types are unknown. `Row` retains the established 104-byte
layout and nested 72-byte record ownership; its six summary words are opaque.

## Implementation and comparison

`recovery.rs` consumes a real owned vector and builds a real Rust linked list.
No inline assembly, machine-byte transplantation or binary-derived source is
used. An allocator adapter declares the observed one-size allocation and
three-argument release boundary. These are unresolved external functions, not
implementations of the target allocator. The fixture implements them using
host malloc/free for the tested types (alignment at most 8); this adapter is
not a general-purpose allocator implementation or integrated node change.

Two sequential rustc 1.95.0 `-O --emit=obj` builds are checked for identical
complete bodies and relocation tables. The final candidate is **240 bytes**;
the target is **246 bytes**. `compiler.hex` and `target.hex` retain both full
bodies. No normalization, padding, clipping, aligned-byte percentage or identity
credit is applied. All compiler relocations and target GOT bindings are retained
in `report.json`. In particular the emitted allocation-shim call, target panic
cleanup sites, helper monomorphizations and external bindings prevent claiming
identity. The baseline using Rust's default allocator had different allocation
arguments and release alignment; the retained adapter models the observed ABI.

The source cleanup calls are compiler-generated. Their target roles are known,
but neither helper body identity nor native unwinder behavior is established
here. No vtable appears in this function. GOT relocation closure is reported;
allocator implementation, allocation-error behavior, unwind metadata and
whole-ELF closure remain unverified.

## Replay and controls

From repository root, no required arguments and no network:

```sh
python3 research/work-items/RE-010-i3919-exchange-rebuild-folder-complete/replay.py
rustfmt --edition 2021 --check research/work-items/RE-010-i3919-exchange-rebuild-folder-complete/{recovery,check}.rs
(cd research/work-items/RE-010-i3919-exchange-rebuild-folder-complete && sha256sum -c MANIFEST.sha256)
git diff --check
```

Requires Python 3, Capstone, pyelftools and pinned Rust 1.95.0. Tool versions
are retained in the report. Replay writes build products only under ignored
`work/worker20-folder-complete`. Optional `--record` deliberately captures
comparison records; normal replay verifies them. Builds are sequential.

84 cases at each of optimization levels 0 and 3 cover capacities and lengths
0, 1, 2, 7, 64, 65 and 129; empty reserved vectors; nested empty reserved and
populated record vectors; original pointer/capacity preservation; row contents
and ordering; exactly one allocation for nonempty input and none for empty;
and nested-record, outer-vector and node release order with single ownership.
No malformed Rust-owned vectors are constructed. Four compiled source mutants
(always retain empty, discard nonempty, wrong record stride, wrong row stride)
must fail runtime controls. Twenty-three target instruction corruptions bypass
the artifact digest and fail independently pinned structural assertions.

## Results and limitations

`make doctor verify > work/worker20-doctor-verify.log 2>&1` ran before edits.
Doctor completed; verify authenticated artifacts and imports, then failed:
`verify_packets: Packet file digest mismatch: src/clearinghouse/src/margin_tiers.rs`.
This unrelated baseline failure is not bypassed or repaired. Full suite and
catalogue verification remain coordinator-owned. Focused final results are in
`offline.log`; the new packet manifest covers all retained evidence.

This closes a missing complete Rust ownership recovery and boundary test gap,
not the existing dependency match or integrated funding correctness. Allocation
failure, actual unwinding and scheduler integration are untested. The next
bounded question is whether a linked compiler build eliminates the shim while
preserving both panic cleanup sites and resolves the two cleanup helper bodies.

Call bindings are independently asserted, not simply masked from comparison:

| Target call role | Target binding | Candidate binding |
| --- | --- | --- |
| Allocate node | GOT `0x64df480` → `0x6355830` | `funding_allocate` |
| Release reserved vector | GOT `0x64df4a0` → `0x635de30` | `funding_release` |
| Allocation error | GOT `0x64df490` → `0x141e251` | Rust `handle_alloc_error` |
| Node cleanup | direct `0x4533d50` | emitted node drop section |
| List cleanup | direct `0x4591e30` | emitted list drop section |
| Resume unwind | direct `0x63f0a50` | `_Unwind_Resume` |
| Cleanup panic (two sites) | GOT `0x64df4c0` → `0x1680cab` | absent in candidate body |

The first three target slots are R_X86_64_RELATIVE entries. Three additional
negative controls redirect each call to another valid relocated slot and must
fail binding assertions. Object relocations retain section names for local drop
symbols as well as external symbol names. An unresolved symbol is not considered
identity merely because its inferred role agrees.
