# RE-010 #3920: validator-disable range collector compiler comparison

Component: dex-registry, specifically the collector called after installing
ValidatorDisabled. Target: Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base: d6b389c6ad3e8bce350a20d03049cd3d6f6e5d42. MIT independently
authored Rust; no inferred source or target bytes used as implementation.

## Question and overlap

Can a Rust range/map/collect implementation reproduce the complete collector
at 0x22b3160..0x22b3298, rather than only its arithmetic relation?
The prior validator-state packet implements its caller, and
RE-004-node115-pdi-range establishes static arithmetic and a streaming model.
The exchange-halt and dex-registry-time-gate packets already cover the next
callee. This packet adds the missing compiler comparison for the materialized
range, not a rediscovery of those semantics. Screening the component registry,
all research/byte-windows registries and seed-candidates found no registered
window containing this address. No registry, gate or existing source is changed.

## Original evidence

All coordinates are ELF virtual addresses; observations.json records the file
offset, complete FDE body hash, bytes, 93 decoded instructions, internal branch
destinations and calls. The whole target digest and exact FDE are checked on
every replay. The direct call at 0x2913ee4 resolves to the collector; the
caller is the already-established FDE 0x2913750..0x2914169.

The incoming aggregate supplies object/start/end words at +0/+8/+16. The
collector forms max(end-start,0), rejects allocation sizes above 2^60-1
elements, and only for a nonempty range reads the stored PDI at object+0x50.
Each word is checked 10000*pdi + start + index. It stores capacity, pointer
and populated length at output+0/+8/+16. The original arithmetic and caller
interpretation are reused from the prior packets, freshly byte authenticated.

Seven call sites are resolved without executing captured instructions:

| Target call VA | Destination | Interpretation / closure |
| --- | --- | --- |
| 0x22b31ab, 0x22b3270 | GOT 0x64df498 -> 0x141e264 | allocation error; opaque |
| 0x22b31bf | GOT 0x64df480 -> 0x6355830 | size-only allocation; opaque |
| 0x22b324e | GOT 0x64df870 -> 0x1681dc0 | multiplication overflow; opaque |
| 0x22b325d | GOT 0x64df520 -> 0x1681da0 | addition overflow; opaque |
| 0x22b328a | GOT 0x64df4a0 -> 0x635de30 | release(pointer,size,0); opaque |
| 0x22b3293 | 0x63f0a50 | unwind PLT edge; unresolved implementation |

The two overflow sites load Location 0x64443f0, whose source binding is
preserved in RE-004-node115-pdi-range. Source-side Location records here refer
to candidate.rs and are deliberately not rewritten to mimic that record.

## Compiler results

candidate.rs contains an ordinary collect implementation and a public
three-word input projection. The optional allocation projection provides only
the observed size-only allocation and three-argument release call signatures.
It has unresolved externals, ignores alignment outside the selected eight-byte
case, and is **object-only**: it is not linked, executed, or a usable allocator.
Behavior tests always use the standard allocator.

All objects are compiled twice with rustc 1.95.0, edition 2021, opt-level 3,
overflow-checks=yes and one codegen unit. Exact commands, object/body/source
SHA-256 values, real ELF relocation records and complete bounded disassembly
are retained in observations.json. Both builds produce identical objects.

| Complete candidate | Target bytes | Source bytes | Result |
| --- | ---: | ---: | --- |
| Generic collect, standard allocator | 312 | 311 | extent mismatch |
| Generic collect, allocation projection | 312 | 309 | extent mismatch |
| Public aggregate, allocation projection | 312 | 312 | 174 raw-equal, 138 unequal bytes |

No normalization or byte placement is performed. Equal size does not imply
identity: the public aggregate retains an extra compiler allocation-marker
call at source offset 0x5d, while the target there saves RSI in RBP. The source
also loads its row pointer earlier and allocates registers differently.
Its ten actual relocation fields include eight call fields and two Location
fields; the target has seven calls. A relocation mask cannot explain these
instruction differences. The public return ABI restores the target-like RAX
return pointer but does not close the remaining mismatch.

This is **zero matching complete FDEs out of one unique target FDE**, with
three alternative candidates, not three target functions. It supplies neither
registered byte credit nor a whole-component denominator. The Rust sysroot
implements collection/allocation machinery; these bytes are not all newly
authored first-party logic.

## Checks and reproduction

From the repository root:

    make doctor verify > work/worker38-range/doctor-verify.log 2>&1
    make reproduce > work/worker38-range/reproduce.log 2>&1
    python3 -B research/work-items/RE-010-i3920-dex-registry-rebuild-validator-range/replay.py
    (cd research/work-items/RE-010-i3920-dex-registry-rebuild-validator-range && sha256sum -c MANIFEST.sha256)
    git diff --check

offline.log preserves the actual focused result. Four tests run for both
source shapes in debug and optimized builds: empty/reversed ranges with an
overflowing PDI, nonzero lower bounds, maximum arithmetic edges, and rejected
allocation counts. Rejected huge counts panic before PDI arithmetic; admitted
huge allocations are never attempted. Four semantic mutants of the generic
candidate (scale, wrapping arithmetic, lower bound, inclusive end) are rejected.
The 1,244 one-byte fingerprint controls authenticate retained target/compiler
bodies; they are not behavioral mutation coverage of the target.

## Assumptions, failures and remaining gaps

The candidate assumes a valid, stable Row reference with the observed PDI
offset. Original full Row type and original iterator type remain inferred.
The allocation adapter is a call-signature projection, not recovered allocator
semantics. Standard Rust panic messages are only host-test observations.
No captured execution, emulation, network services or chain activity were used.

The compiler identity attempts fail as recorded above; none is silently
normalized into a match. A scratch ThinLTO object attempt with multiple CGUs
reported incompatible output options and produced no requested object; it
contributes no result. Production code remains the prior tested operation.
Full authorization, halt effects, native allocator/unwind closure, persistence
and node integration remain outside this packet.

Next question: recover the cross-crate/inlining boundary that removes the
allocation marker and retains the target register schedule, then compare
full extents again before attempting relocation placement. No gate requested.
