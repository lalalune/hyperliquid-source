# RE-011 #3918: close the accelerated read-precompile result formatter path

Component: evm (consumer attribution, not first-party ownership of the helper).
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Inspected coordinator snapshot/base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`.
Static analysis only; no target execution, networking, registry edits or gates.
Independently authored Rust candidate and new checks are MIT.

## New proof and overlap

The result-hex packet explicitly left the bit-9-set helper unqualified. This
packet interprets the complete helper, joins it through the original formatter's
actual call boundary, and compares both outputs with independently compiled Rust.
It closes the successful accelerated path, including all scalar tails and lazy
feature initialization at its stubbed boundary. The prior scalar-only packet,
string-writer work and other implementations are unchanged.

The catalogue already registers this helper as `node115-fde-twin-4ef75a0`, a
const-hex 1.14.0 dependency twin of 0x1435a90. Although its label says relocation
destinations are unverified, the underlying foundation-fde-twins/windows.json
record already contains four equal destinations. Neither the byte shape nor
those destinations are new findings. Our fresh compiler comparison corroborates
that record; **no additional byte coverage or first-party ownership is claimed**.
The new contribution is the instruction-derived output comparison of the entire
helper and the joined accelerated caller, with bounds and corruption controls.
The bit9-arms packet classified the family without tracing its internals.
Consulted both packets, the result-envelope/binary/hex packets, components.json,
the empty seed-candidates catalogue, and the exact byte-coverage row. The known
prior string refresh commit was not restored or repeated.

## Observations

All addresses are original ELF VAs. replay.py authenticates the complete ELF,
checks executable-section membership, actual FDE extents, full linear decode
and every internal branch destination. The helper is `[0x4ef75a0,0x4ef76df)`,
319 bytes / 76 instructions, with no calls. It consumes RDI=input, RSI=length,
RDX=destination. Sixteen input bytes produce 32 output bytes per vector pass.
The four-dword logical shift, nibble mask, byte shuffle and low/high byte
interleaves emit high nibble then low nibble. The paired scalar tail and final
odd byte complete lengths not divisible by sixteen. Length zero writes nothing.
The tail uses one saved RBX slot; replay checks RBX and RSP restoration.

The two constants are sixteen 0x0f bytes at 0x4503b0 and the lowercase alphabet
at 0x455d40. The caller FDE `[0x58603e0,0x5860563)` tests bit 0x200, sets
RDI/RSI to input/length and RDX to allocated output+2, and calls the helper at
0x5860469 after writing `0x`. Caller and helper body hashes, branch edges,
selected xref, encoded displacements and compact complete helper disassembly
are retained. This is selected caller closure, not an exhaustive xref census.

The caller's allocator, feature-word slot and initializer have checked RELATIVE
relocations at 0x64df480/0x64dfa60/0x64dfa68 to
0x6355830/0x6500098/0x5cadd50. The static caller evaluator models successful
allocation and feature initialization returning 0x200; those native functions
are not reconstructed. The child receives the bytes and length from the actual
call arguments and writes its interpreted output back into caller memory.
Caller-saved registers are poisoned after the boundary.

## Rust, raw comparison and controls

candidate.rs recovers the complete helper with Rust SSSE3 intrinsics and a
scalar tail, plus an independent successful formatter wrapper. It is a packet
candidate, not a newly integrated production crate. The wrapper checks output
length and uses Rust allocation policy. Native runs execute only this authored
Rust, after checking SSSE3 support. The target remains data throughout.

Two optimized builds produce identical rlibs and objects. The complete compiler
helper is 319 bytes: 303/319 raw-equal bytes, with all sixteen differences in
four actual R_X86_64_PC32 relocations (offsets 21, 29, 174, 294; width 4,
addend -4). Excluding precisely those fields leaves 303/303 equal bytes.
Each symbol's complete 16-byte data referent matches the original destination.
There are no calls or dynamic relocations inside the helper or its tables.
No branch/register/opcode normalization is used; compiled.txt and report.json
retain raw bytes, mismatches, symbol names, table contents and hashes. No
relocated executable or transplanted machine code is produced.

The 568 fixtures cover lengths 0..129 and 255/256/257/1023/1024/1025,
every input byte value in every vector lane and scalar-tail position, plus
all sixteen alignments around vector boundaries. All 76 helper instructions
are visited. Debug and optimized compiled output agree with interpreted output;
input immutability and destination canaries are checked. The joined formatter
also passes 568 cases, including 284 lazy-initializer cases, visiting 47/104
caller instructions on these accelerated successful paths.

Four compiled wrong candidates are rejected: uppercase alphabet (540 mismatches),
vector mask (504), vector shift (504), scalar low nibble (461). Three independent
scratch target mutations at 0x4ef75dd/0x4ef766a/0x4ef7603 are rejected with the
capture digest guard intentionally bypassed only for those scratch decodes.
Short input and output regions fail the static memory bounds checks. All real
comparisons require the authenticated capture. selected.json retains compact
boundary outputs; report.json contains full deterministic output digests.

The oracle reuses the prior MIT scalar register/memory evaluator, extends it
with packed instruction semantics and strict helper memory bounds, and extends
its caller evaluator at the actual accelerated call. Imported input hashes are
pinned in report.json. This is static instruction interpretation, not native
execution of the capture or a proof over every possible input.

## Replay and validation

Run from repository root, with no required arguments:

```sh
python3 research/work-items/RE-011-i3918-evm-rebuild-result-simd/replay.py
rustfmt --edition 2021 --check research/work-items/RE-011-i3918-evm-rebuild-result-simd/{candidate,probe}.rs
make doctor > work/w34-doctor.log 2>&1
make verify > work/w34-simd/final-verify.log 2>&1
make reproduce > work/w34-simd/reproduce.log 2>&1
git diff --check
```

Replay checks MANIFEST.sha256 and the saved reports, writes only work/w34-simd,
and builds serially (one rustc process at a time). Tools: Linux x86-64,
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3 and 0.
Exact build commands are in replay.py; source paths are remapped to /recovered.
All listed checks passed. Doctor reports analysis_ready=true and
exact_rebuild_ready=false. Full suite/catalogue review belongs to the coordinator.

Initial development checks caught Capstone reporting disp_size=2 on the two
prefixed movdqa instructions. Replay instead verifies each actual four-byte
signed displacement against the decoded operand and exact instruction end.
The first scalar-mask mutation fixture used even bytes at the modified sites
and did not distinguish the mutation. It was replaced by an odd-byte fixture;
the final control rejects it. These failed development checks were corrected,
not bypassed.

## Remaining gaps

No whole-component, whole-ELF or linked-placement identity is claimed. Original
source provenance for this exact monomorphization is inherited from the existing
dependency attribution, not newly proven here. This packet does not integrate
the candidate into a production crate, reproduce CPU initialization, allocator
failure, invalid pointers/overlap, huge allocations, unwind behavior or native
formatter result ABI. The concrete result serializer still needs a joined
human-readable envelope/string/formatter comparison. That integration, with
both feature paths, is the next bounded question; no acceptance gate changes.
