# RE-002 #3929: encoder Kind and numeric callback fork ownership

RR02 partial private-fork provenance. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `32d4ba6fa2cf17f1b34236bc2c0768b15e0d7b8d`. New code is MIT.
No registry, coverage or acceptance-gate changes.

## Question and result

The zforks ThinLTO census labels both `hyper::proto::h1::encode::Kind::fmt`
bodies `high_entropy_multi_copy`, leaving their fork ownership ambiguous.
Unlike earlier worker-47 packets about DecodedLength and ChunkSize, this packet
reconstructs the separate encoder enum formatter and compares its complete
numeric callee. Inspection of `git log --all`, current catalogue/seed records
and existing packet READMEs found no prior ownership proof for these two leaves.
A pre-commit fetch advanced origin/main to `988275069`; a focused search of
that revision found no packet README covering either Kind address.
The census is a naming lead; this replay independently checks target bytes,
FDE bounds, compiler objects, data and references.

| Consumer context | Kind complete ELF VA FDE | Numeric complete ELF VA FDE | Kind Debug vtable |
| --- | --- | --- | --- |
| Vendor Hyper | `0x2e705d0..0x2e70749` | `0x2e74320..0x2e744c5` | `0x6457f50` |
| Private Hyper fork | `0x2e8c990..0x2e8cb09` | `0x2e8b070..0x2e8b215` | `0x645ce50` |

Observation: each 377-byte Kind body tests a 64-bit tag at offset zero. Tag 0
writes `Chunked`; tag 1 formats the unsigned 64-bit value at offset eight as
`Length(...)`; the remaining valid enum tag writes `CloseDelimited`.
Rust's ordinary/alternate Debug formatting branches and error propagation are
present in the full comparison. Invalid enum discriminants are outside the
model's valid Rust ABI domain; this is not a claim about their runtime behavior.
Both Debug vtables have null drop, size 16, alignment 8, and a relocated method
pointer to the corresponding Kind body.

Each Kind body calls its numeric helper twice. The freshly compiled helper is
Rust's Debug implementation for `&u64`: decimal by default, lowercase or
uppercase hexadecimal when the corresponding Formatter flags are set. The
complete **200-byte decimal-pair table**, both **16-byte hexadecimal alphabets**,
and **two-byte `0x` prefix** compare exactly through compiler data relocations.
Both target helpers use the same four data objects and the same GOT slot
`0x64dfa00`, resolving to `0x167e9d0` (`Formatter::pad_integral` by the compiler
relocation symbol). This separates shared Rust numeric behavior from Hyper
fork attribution. It does not imply exclusive ownership of generic code.

## Caller proof

Eight instruction-boundary loads of Writing Debug callbacks resolve through
`0x64e76d8` (vendor) or `0x64e0508` (fork). Their five containing FDEs carry
consistent Hyper panic Location paths. Two loads use vendor context; six use
fork context. The replay enumerates the specified RIP MOV/LEA and indirect
CALL/JMP encodings and validates each hit by decoding from its containing FDE.
It does not claim all possible pointer-flow encodings or data-only consumers.

The intermediate Writing bodies are `0x2e70900..0x2e70c07` and
`0x2e8ccc0..0x2e8cfc7`. Each contains two references to its Kind Debug vtable.
Those four references plus the real vtable relocation close the incoming
attribution chain. Intermediate bodies are hashed and their relevant
instructions retained, but are not newly compiler-compared here. Embedded
`z_forks/hyper-fork/` and `/home/ubuntu/hl/code_Mainnet/z_vendor/hyper/` paths
are target data, not accessed directories. Observation: the paths agree along
the eight consumer edges. Inference: the two Kind implementations serve the
respective fork/vendor groups. Their identical semantics do not identify a
unique upstream version, private revision or patch set.

## Compiler comparison and controls

`model.rs` independently declares a three-variant Rust enum with derived Debug;
it contains no captured bytes or addresses and has no Cargo dependencies.
The compiler supplies the standard Rust formatting implementation. Two fresh,
sequential Rust 1.95.0 ThinLTO builds produce identical code and relocation
records. All **1,468 non-relocation bytes across four complete FDEs / 1,596 bytes**
agree. Raw-equal counts are 341/377 and 337/377 for Kind, and 397/421 for each
numeric helper. Only the actual 4-byte compiler relocation fields are masked:
ten per Kind and six per numeric helper. No padding, instruction rewriting,
additional constant masks or target-byte insertion is used.

Original instruction bytes, file offsets, FDE extents, body hashes, source
symbols, masks, raw differences, outgoing references, vtable headers and
compact caller excerpts are in `observations.json`. Each Kind body also refers
to a 48-byte standard formatting adapter vtable: its full source data and
relocations, target header and three target method FDE hashes are retained.
Only the header is data-equal checked; those method bodies and their placement
remain unqualified. The final writer vtable is supplied by the caller.
`pad_integral` is bound and hashed, not independently rebuilt in this packet.
Unwind metadata and transitive helper closure remain open.

The independent compiler negatives are useful distinctions:

- Renaming `Length` to equal-length `Extent` preserves the code comparison but
  fails the referenced label comparison for both target copies.
- Changing the payload to `i64` fails the complete numeric callee comparison;
  the unsigned interpretation cannot be inferred from the parent call mask alone.
- The checker rejects 1,468 individual unmasked instruction-byte mutations,
  534 individual literal-byte mutations, eight shortened/extended extents,
  two wrong numeric-callee bindings, and all eight swapped ownership labels.

Static boundary checks cover zero, decimal transitions 9/10, 99/100, 999/1000,
9999/10000, 9999999/10000000, and signed/unsigned 64-bit endpoints. They validate
all 100 decimal pairs and reconstruct decimal text from the compared table;
hexadecimal expectations and the signed-negative interpretations are recorded.
These are static data/predicate checks, not target or probe execution tests.

## Replay and verification

From the assigned repository root on Linux with Python 3, Capstone,
pyelftools and `rustc 1.95.0 (59807616e 2026-04-14)`:

```sh
python3 -B research/work-items/RE-002-i3929-forks-ownership-encoder-kind/replay.py
(cd research/work-items/RE-002-i3929-forks-ownership-encoder-kind && sha256sum -c MANIFEST.sha256)
```

Replay takes no arguments, performs fresh builds, compares against the committed
observations and writes only under ignored `work/worker47-round5/`. Compiler
flags are edition 2021, opt-level=3, overflow-checks=yes, lto=thin, save-temps;
only one compiler runs at a time. These are sufficient experimental flags,
not a reconstruction of the node's production build configuration.
The script imports static ELF/FDE helpers from the prior decoded-length packet
and `tools/x86_115.py`; it never uses their interpreter. No captured ELF,
compiled probe, network service or emulation is run.

`make doctor verify` and `make reproduce` passed; compact original results are
in `validation.log`, full logs under `work/worker47-round5/`. `offline.log`
records the fresh no-argument replay. The full suite/catalogue remain assigned
to the coordinator. No full-identity or full-issue-completion claim is made.

Exploratory failures are retained honestly: the initial probe retained a
zero-sized function item instead of a function pointer and emitted no Kind
body. Explicit pointer coercion retained it. The initial comparator did not
resolve ThinLTO data definitions in other objects; the next revision used a
section remainder instead of a 16-byte symbol extent for one alphabet. Both
failed checks were corrected to use real symbol definitions and sizes; no
comparison mask was expanded to hide the mismatch.

## Remaining gaps

This resolves the encoder callback attribution and establishes an independent
complete helper comparison with its numeric data objects. Exact Hyper version,
private source revision, whole crate graph, all incoming pointer flows,
intermediate Writing implementation, formatting-adapter method identities,
full unwinding and whole-node identity remain open. The next bounded question
is whether a version-sensitive non-formatting function reached from these
separated consumer groups distinguishes the original Hyper snapshots.
