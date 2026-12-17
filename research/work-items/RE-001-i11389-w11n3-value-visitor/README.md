# RE-001 / #11389 / #3929: tuple-expected boolean visitor with a late result niche

Component: foundation, vendored `serde_core::de::Visitor`; no bridge or DEX
implementation changes or attribution. Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54` (coordinator/w11).
No fetch, target execution, external service, or registry/progress edit.

## New observation

The unregistered complete function **[0x586ad10, 0x586ad86)** is the default
Serde boolean rejection visitor for a result layout with a 64-bit niche tag
at output offset 40. It calls the rmp-serde error constructor, writes tag 4,
and returns the original output pointer. The input byte is stored as
`Unexpected::Bool` (discriminant 0). Both valid boolean values reject.
The Expected object is zero-sized and formats `a tuple of size 2`.

The target FDE covers precisely the decoded straight-line body ending in
`ret`; there are no local branches or uncovered instruction bytes. The replay
checks both target and compiled source FDE extents. A separately decoded
caller edge at `0x4c23e86` calls this entry from the FDE
`[0x4c23c30,0x4c23efb)`. That caller is a lead, not an application ownership
proof. No original application type, field names, or exclusive domain ownership
are inferred. In particular, use by bridge/DEX callers has not been excluded;
the recovered implementation itself is the shared vendored visitor.

The live byte registry and address searches in existing packets had no visitor
record at this address. Scanning previously registered visitor templates did
not recover it. The new layout probe supplies the missing offset-40/tag-4 ABI.
This does not repeat worker 3's allocated-owner cleanup packet or either
reserved target.

## Implementation and comparison

`harness/src/main.rs` is independently authored MIT Rust. It invokes the
unmodified, locally vendored `serde_core 1.0.229` default visitor. The artificial
`repr(C)` probe Value is 48 bytes, with a four-variant `repr(u64)` tag at offset
40. This is an ABI witness, **not** a proposed original tuple representation.
The compiler's generic visitor is compared, not the exported harness wrapper.

Two offline ThinLTO builds produce the same complete 118-byte compiler body.
100 bytes equal the unrelocated object directly. All remaining differences
are accounted for by five actual ELF relocation records. Applying their
recorded addends and the checked bindings gives complete byte equality, without
masks, omitted tails, instruction rewrites, or target byte transplantation.
`comparison.json` retains the raw compiler bytes, hashes and relocation records.
`target.asm` is the complete target instruction transcript.

| Operand offset | ELF relocation | Destination and check |
| --- | --- | --- |
| 31 | PC32 | `0x64b1e30`: 32-byte Expected vtable, raw `(0,0,1,0)`; only slot 24 has a dynamic relative relocation to `0x5941c90` |
| 53 | GOTPCREL | `0x64dfed0`: dynamic relative relocation to registered `Unexpected::fmt` at `0x5c4f380` |
| 75 | PC32 | `0x57a6f70`: complete 16-byte Expected Display adapter equals compiler output |
| 87 | PC32 | `0x44f07a`: complete 30-byte compiler formatting descriptor equals target non-code data |
| 97 | PLT32 | `0x4892290`: complete registered 154-byte rmp-serde Error::custom helper rechecked against retained compiled evidence |

The source vtable relocation is independently checked for absolute-pointer
kind, offset 24, zero addend and an Expected formatter symbol. The target
vtable relocation has relative kind 8. The rebuilt 25-byte Expected formatter
also matches after placing its single literal reference at `0x937c9d`; all
17 literal bytes are checked. Existing independently rebuilt records for the
four helper/formatter destinations are re-compared in full, with their paths
and hashes recorded in the report. Those are supporting checks, not new work
or coverage credit.

The first ordinary optimized probe produced a 108-byte function: optimizer
specialization removed the shared formatting-descriptor argument and the
output-pointer return. Multiple error formatting uses restore the shared
argument; `-C link-dead-code=yes` preserves the visitor ABI. This compiler
setting is a reproduction method, not a claim about the node's build flags.
No machine-code edits were used to repair the unsuccessful probe.

## Reproduce

Run at repository root, offline:

```sh
python3 research/work-items/RE-001-i11389-w11n3-value-visitor/replay.py
(cd research/work-items/RE-001-i11389-w11n3-value-visitor && sha256sum -c MANIFEST.sha256)
```

The no-argument replay builds into packet-local ignored `build-second/` and
`build-replay/`, and runs only the independently authored probe. It requires
no pre-existing build output. Cargo is locked and offline, with crates.io
replaced by `src/node-runtime/vendor`. Dependencies and their licenses remain
in that existing repository vendor directory: serde/serde_core 1.0.229
(MIT OR Apache-2.0), rmp-serde 1.3.0 (MIT), rmp 0.8.15 (MIT), and their locked
transitives. No upstream source is copied into this packet.

Tools: rustc 1.95.0 (`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM
22.1.2), cargo 1.95.0, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
GNU objdump 2.42, Linux x86-64. Release settings: opt-level 3,
overflow-checks true, ThinLTO, `-C link-dead-code=yes -C save-temps`.
The profile uses the system allocator; it does not claim the node allocator.

`doctor.log`, `verify.log`, and `reproduce.log` record successful
`make doctor`, `make verify`, and `make reproduce`. Ghidra is unavailable;
this packet uses complete bounded static ELF/disassembly inspection instead.
`offline.log` records the successful two-build replay and controls.

## Controls and limits

For each build: false/true error-message tests, three Rust layout assertions,
118 single-byte compiler mutations, 12 relocation-metadata corruptions,
five destination shifts, two start shifts, two extent changes, 79 data-byte
mutations, and two dynamic-pointer swaps. The data controls exercise strict
byte/pointer comparisons; no malformed captured code is executed. Source FDE,
target FDE, symbol size, instruction coverage and return boundary all agree.

The original application type and higher-level consumers remain unknown.
This packet establishes a complete vendored visitor and its direct bindings;
it does not prove that all application callers lie outside bridge/DEX. The
fresh probe's Error::custom body differs from the target (157 versus 154
bytes), so that destination is checked using the existing target-qualified
helper evidence, not falsely claimed as a fresh rebuild match. Recursive
helper closure, allocator equivalence, exception metadata equivalence and
whole-ELF identity remain open. Tests execute only the new probe, not node
#115. No gate, percentage, or numerical completion credit is requested.
Next question: resolve the concrete result type behind caller `0x4c23c30`
without confusing this layout witness with an application definition.
